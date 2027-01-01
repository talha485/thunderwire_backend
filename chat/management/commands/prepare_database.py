import psycopg
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.db.migrations.recorder import MigrationRecorder
from psycopg import sql

OLD_NAME = 'thunderwire_db'
OLD_LAYOUT = '0002'  # the last chat migration of the first version
TABLES = ['auth_user', 'chat_session', 'chat_message']


def connect(name, **options):
    database = settings.DATABASES['default']
    return psycopg.connect(dbname=name, user=database['USER'], password=database['PASSWORD'],
                           host=database['HOST'], port=database['PORT'], **options)


class Command(BaseCommand):
    help = ('Creates the database if it does not exist yet, with a copy of all accounts and messages '
            f'from the first version ({OLD_NAME}), which is only read. Then runs migrate.')

    def handle(self, *args, **options):
        name = settings.DATABASES['default']['NAME']
        try:
            with connect('postgres', autocommit=True) as server:
                existing = {row[0] for row in server.execute('SELECT datname FROM pg_database')}
                if name not in existing:
                    server.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))
                    self.stdout.write(f'Created the database {name}')
            if OLD_NAME in existing and name != OLD_NAME and not self.has_new_layout():
                # The rows are copied into the old layout; migrate then changes them as usual.
                call_command('migrate', 'auth', interactive=False, verbosity=0)
                call_command('migrate', 'chat', OLD_LAYOUT, interactive=False, verbosity=0)
                self.copy_rows(name)
        except psycopg.Error as exc:
            raise CommandError(f'cannot prepare the database: {exc}') from exc
        call_command('migrate', interactive=False, verbosity=options['verbosity'])

    def has_new_layout(self):
        applied = {number for app, number in MigrationRecorder(connection).applied_migrations() if app == 'chat'}
        return any(number[:4] > OLD_LAYOUT for number in applied)

    def copy_rows(self, name):
        """One transaction: after a crash the copy is either complete or not there, and the next start goes on."""
        with connect(OLD_NAME) as old, connect(name) as new:
            old.read_only = True
            old.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ  # all tables from the same moment
            if old.execute("SELECT to_regclass('chat_message')").fetchone()[0] is None:
                return  # the old version was never used
            if new.execute('SELECT EXISTS (SELECT FROM auth_user)').fetchone()[0]:
                return  # already copied
            for table in TABLES:
                columns = [column.name for column in new.execute(
                    sql.SQL('SELECT * FROM {} LIMIT 0').format(sql.Identifier(table))).description]
                target = sql.SQL('{} ({})').format(
                    sql.Identifier(table), sql.SQL(', ').join(map(sql.Identifier, columns)))
                with old.cursor().copy(sql.SQL('COPY {} TO STDOUT').format(target)) as source, \
                        new.cursor().copy(sql.SQL('COPY {} FROM STDIN').format(target)) as destination:
                    for block in source:
                        destination.write(block)
                # New rows continue after the copied ids.
                new.execute(sql.SQL('SELECT setval(pg_get_serial_sequence({}, {}), max(id)) FROM {}').format(
                    sql.Literal(table), sql.Literal('id'), sql.Identifier(table)))
            count = new.execute('SELECT count(*) FROM chat_message').fetchone()[0]
        self.stdout.write(f'Copied the accounts and {count} messages from {OLD_NAME}')
