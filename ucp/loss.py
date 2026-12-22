"""Packet-loss simulator: pretends the network lost some packets."""
import random


class LossSimulator:
    def __init__(self, rate: float = 0.0, seed=None):
        self._random = random.Random(seed)
        self.rate = rate

    @property
    def rate(self):
        return self._rate

    @rate.setter
    def rate(self, value):
        if not 0 <= value <= 1:
            raise ValueError('loss rate must be between 0 and 1')
        self._rate = value

    def should_drop(self) -> bool:
        return self._random.random() < self._rate
