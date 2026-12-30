"""Read a GeoIPList independently, compare every IP interval with DB-IP CSV and PRIVATE."""
import csv
import gzip
from heapq import merge
from ipaddress import ip_network
from pathlib import Path
from socket import AF_INET, AF_INET6, inet_pton
from sys import argv


def var(buf, pos):
    val = 0
    for n in range(10):
        byte = buf[pos]
        pos += 1
        val |= (byte & 127) << (7 * n)
        if byte < 128:
            return val, pos
    raise ValueError("invalid varint")


def get(buf, pos, field):
    tag, pos = var(buf, pos)
    assert tag == field * 8 + 2
    size, pos = var(buf, pos)
    assert pos + size <= len(buf)
    return buf[pos:pos + size], pos + size


def intervals(data):
    current = 0
    while current < len(data):
        msg, current = get(data, current, 1)
        code, pos = get(msg, 0, 1)
        yield bytes(code).decode('ascii'), msg[pos:]


def networks(code, buf):
    pos = 0
    last = None
    while pos < len(buf):
        cidr, pos = get(buf, pos, 2)
        ip, p = get(cidr, 0, 1)
        assert len(ip) in (4, 16)
        assert cidr[p] == 16
        prefix, p = var(cidr, p + 1)
        assert p == len(cidr) and prefix <= len(ip)*8
        count = 1 << (len(ip) * 8 - prefix)
        start = int.from_bytes(ip, 'big')
        assert start % count == 0
        if last is not None:
            width, base, prev = last
            assert (width, base) < (len(ip), start)
            if width == len(ip) and prev == count and base + count == start:
                assert base % (2 * count) != 0, 'redundant sibling CIDRs'
        last = len(ip), start, count
        yield len(ip), start, start + count - 1, code


def validate(file, source):
    groups = list(intervals(memoryview(file.read_bytes())))
    assert len(set(k for k, _ in groups)) == len(groups)
    assert {'CN', 'US', 'PRIVATE'} <= set(k for k, _ in groups)
    private = [ip_network(block) for block in """
        0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
        172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
        198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4
        240.0.0.0/4 ::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8""".split()]
    previous = {4: -1, 16: -1}
    totals = {4: 0, 16: 0}
    private_total = {4: 0, 16: 0}
    rows = 0
    csv_end = -1
    with gzip.open(source, 'rt', encoding='utf-8-sig', newline='') as stream:
        reader = csv.reader(stream)
        for width, start, end, code in merge(*(networks(k, v) for k, v in groups)):
            assert previous[width] + 1 == start
            previous[width] = end
            totals[width] += 1
            if start == 0:
                csv_end = -1
            if code == 'PRIVATE':
                allowed = sum(max(0, min(end, int(x.broadcast_address)) -
                                  max(start, int(x.network_address)) + 1)
                              for x in private if x.max_prefixlen == width*8)
                assert allowed == end - start + 1
                private_total[width] += allowed
            while start <= end:
                if start > csv_end:
                    a, b, original = next(reader)
                    rows += 1
                    family = AF_INET if width == 4 else AF_INET6
                    assert int.from_bytes(inet_pton(family, a), 'big') == start
                    csv_end = int.from_bytes(inet_pton(family, b), 'big')
                assert code == 'PRIVATE' or original == code
                start = min(end, csv_end) + 1
        assert next(reader, None) is None
    for width in (4, 16):
        assert previous[width] + 1 == 1 << (width * 8)
        assert private_total[width] == sum(x.num_addresses for x in private if x.max_prefixlen == width*8)
    print(f'Validated {len(groups)} GeoIP entries against {rows} records. IPv4: {totals[4]}, IPv6: {totals[16]} CIDRs.')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("Use Python without -O")
    validate(Path(argv[2]), Path(argv[1]))
