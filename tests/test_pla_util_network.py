"""Tests for the Scapy send/receive helpers, using the real AsyncSniffer."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest
from scapy.automaton import ObjectPipe
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.sendrecv import AsyncSniffer

LIB_PATH = Path(__file__).resolve().parents[1] / "custom_components/homeplug_av/pla-util-py"
if str(LIB_PATH) not in sys.path:
    sys.path.insert(0, str(LIB_PATH))

from pla_util_py import network

HOST = "02:00:00:00:00:01"
ADAPTERS = ("02:00:00:00:00:0a", "02:00:00:00:00:0b")
ETHER_TYPE = 0x88E1


class _Wire:
    """In-memory link: records sent frames and answers with canned replies."""

    def __init__(self) -> None:
        self.replies: list = []
        self.sent: list = []
        self.sniffers: list[AsyncSniffer] = []
        self.send_error: Exception | None = None

    def sniffer(self, iface, **kwargs) -> AsyncSniffer:
        self.pipe = ObjectPipe("wire")
        sniffer = AsyncSniffer(opened_socket=self.pipe, **kwargs)
        self.sniffers.append(sniffer)
        return sniffer

    def sendp(self, frame, **kwargs) -> None:
        if self.send_error is not None:
            raise self.send_error
        self.sent.append(frame)
        for reply in self.replies:
            self.pipe.send(reply)


def _reply(src: str, dst: str = HOST):
    return Ether(src=src, dst=dst, type=ETHER_TYPE) / Raw(b"reply")


@pytest.fixture
def wire(monkeypatch):
    wire = _Wire()
    monkeypatch.setattr(network, "AsyncSniffer", wire.sniffer)
    monkeypatch.setattr(network, "sendp", wire.sendp)
    monkeypatch.setattr(network, "get_if_hwaddr", lambda iface: HOST)
    yield wire
    assert wire.sniffers
    assert not any(sniffer.thread.is_alive() for sniffer in wire.sniffers)


def _send(func=network.send_message, **kwargs):
    kwargs.setdefault("timeout", 0.2)
    return func(b"ping", interface="eth0", ether_type=ETHER_TYPE, **kwargs)


def test_send_message_returns_first_matching_reply_without_waiting(wire) -> None:
    wire.replies = [_reply(ADAPTERS[0], dst="02:00:00:00:00:99"), _reply(ADAPTERS[1])]

    started = time.monotonic()
    packet = _send(timeout=5)

    assert packet[Ether].src == ADAPTERS[1]
    assert time.monotonic() - started < 2


def test_send_message_returns_none_and_stops_capture_on_timeout(wire) -> None:
    assert _send() is None
    assert len(wire.sent) == 1


def test_send_message_ignores_other_adapters_when_unicast(wire) -> None:
    wire.replies = [_reply(ADAPTERS[1])]

    assert _send(dest_mac=ADAPTERS[0]) is None


def test_send_message_collect_returns_all_replies(wire) -> None:
    wire.replies = [_reply(mac) for mac in ADAPTERS]

    packets = _send(network.send_message_collect)

    assert [packet[Ether].src for packet in packets] == list(ADAPTERS)


def test_send_message_collect_returns_empty_list_on_timeout(wire) -> None:
    assert _send(network.send_message_collect) == []


@pytest.mark.parametrize("func", [network.send_message, network.send_message_collect])
def test_capture_is_stopped_when_sending_fails(wire, func) -> None:
    wire.send_error = OSError("link down")

    with pytest.raises(OSError, match="link down"):
        _send(func)


@pytest.mark.parametrize("func", [network.send_message, network.send_message_collect])
def test_capture_startup_error_is_raised(monkeypatch, func) -> None:
    class _BrokenSniffer(AsyncSniffer):
        def _run(self, *args, **kwargs):
            raise PermissionError("raw sockets not permitted")

    monkeypatch.setattr(network, "AsyncSniffer", _BrokenSniffer)
    monkeypatch.setattr(network, "get_if_hwaddr", lambda iface: HOST)
    monkeypatch.setattr(network, "sendp", lambda *args, **kwargs: pytest.fail("sent"))
    before = threading.active_count()

    with pytest.raises(PermissionError, match="not permitted"):
        _send(func)

    assert threading.active_count() == before
