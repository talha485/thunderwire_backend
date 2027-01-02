from django.urls import path
from . import views
from .live import live_view

urlpatterns = [
    path('register/', views.RegisterView.as_view(), name='register'),
    path('login/', views.LoginView.as_view(), name='login'),
    path('logout/', views.LogoutView.as_view(), name='logout'),
    path('password/', views.PasswordView.as_view(), name='password'),
    path('password/forgot/', views.ForgotPasswordView.as_view(), name='password-forgot'),
    path('password/reset/', views.ResetPasswordView.as_view(), name='password-reset'),
    path('email/', views.EmailView.as_view(), name='email'),
    path('status/', views.StatusView.as_view(), name='status'),

    path('live/', live_view, name='live'),
    path('overview/', views.OverviewView.as_view(), name='overview'),
    path('users/list/', views.UserListView.as_view(), name='users-list'),
    path('users/<int:user_id>/photo/', views.UserPhotoView.as_view(), name='user-photo'),
    path('profile/', views.ProfileView.as_view(), name='profile'),
    path('profile/photo/', views.PhotoView.as_view(), name='profile-photo'),

    path('messages/send/', views.SendMessageView.as_view(), name='messages-send'),
    path('messages/history/', views.MessageHistoryView.as_view(), name='messages-history'),
    path('messages/search/', views.SearchView.as_view(), name='messages-search'),
    path('messages/<uuid:msg_id>/', views.MessageView.as_view(), name='message'),
    path('messages/<uuid:msg_id>/hide/', views.HideView.as_view(), name='message-hide'),
    path('messages/<uuid:msg_id>/react/', views.ReactionView.as_view(), name='message-react'),
    path('read/', views.ReadView.as_view(), name='read'),
    path('typing/', views.TypingView.as_view(), name='typing'),

    path('files/', views.FileUploadView.as_view(), name='files-upload'),
    path('files/<uuid:file_id>/', views.FileView.as_view(), name='files-download'),

    path('groups/', views.GroupListView.as_view(), name='groups'),
    path('groups/<int:group_id>/members/', views.GroupMembersView.as_view(), name='group-members'),
    path('groups/<int:group_id>/join/', views.GroupJoinView.as_view(), name='group-join'),
    path('groups/<int:group_id>/leave/', views.GroupLeaveView.as_view(), name='group-leave'),

    path('calls/signal/', views.CallSignalView.as_view(), name='call-signal'),
    path('calls/log/', views.CallLogView.as_view(), name='call-log'),
]
