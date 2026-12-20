"""Validate multipart kernel replies in stock Python integration probes."""
import struct


def dump_records(receive, sequence, kind, minimum, port=None):
    """Yield the payloads. A successful DONE must terminate the last datagram."""
    while True:
        packet = receive()
        assert packet, 'empty netlink datagram'
        offset = 0
        while offset < len(packet):
            size, message, flags, seq, sender = struct.unpack_from('=IHHII', packet, offset)
            end = offset + ((size + 3) & ~3)
            assert size >= 16 and end <= len(packet) and seq == sequence
            assert port is None or sender == port
            assert flags & 2 and not flags & 0x10  # NLM_F_MULTI, not NLM_F_DUMP_INTR.
            if message == 3:  # NLMSG_DONE
                assert size >= 20 and end == len(packet)
                assert struct.unpack_from('=i', packet, offset + 16)[0] == 0
                return
            assert message == kind and size >= 16 + minimum
            yield packet[offset + 16:offset + size]
            offset = end


def socket_dump(stream, sequence, kind, minimum):
    def receive():
        packet, source = stream.recvfrom(65537)
        assert len(packet) <= 65536 and source == (0, 0), source
        return packet
    return dump_records(receive, sequence, kind, minimum, stream.getsockname()[0])
