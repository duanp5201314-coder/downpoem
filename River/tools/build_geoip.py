"""Build a Mihomo GeoIPList from a sorted DB-IP Country Lite CSV.gz (Python 3.9+).

Usage: python build_geoip.py country.csv.gz geoip.dat

IP geolocation by DB-IP (https://db-ip.com/), IP to Country Lite.
Source: https://db-ip.com/db/download/ip-to-country-lite
Data license: CC BY 4.0, https://creativecommons.org/licenses/by/4.0/
Changes: PRIVATE address ranges classified separately, adjacent equal ranges
merged and converted to IPv4/IPv6 CIDRs, encoded as V2Fly GeoIPList protobuf.
Keep this attribution with the generated file.
"""
import argparse
import csv
import gzip
import hashlib
from ipaddress import ip_network
from pathlib import Path
from socket import AF_INET, AF_INET6, inet_pton


# Address set consistent with https://github.com/v2fly/geoip/blob/master/plugin/special/private.go
PRIVATE = """
0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3
::/127 fc00::/7 fe80::/10 ff00::/8
"""


def rows(source):
    """Require the complete ordered IPv4 and IPv6 partitions of the Lite CSV."""
    last = {4: -1, 16: -1}
    with gzip.open(source, 'rt', encoding='utf-8-sig', newline='') as stream:
        for number, (left, right, code) in enumerate(csv.reader(stream), 1):
            family = AF_INET6 if ':' in left else AF_INET
            start = inet_pton(family, left)
            width = len(start)
            first = int.from_bytes(start, 'big')
            end = int.from_bytes(inet_pton(family, right), 'big')
            if first != last[width] + 1 or end < first:
                raise ValueError(f'gap, overlap or reversed range at line {number}')
            if len(code) != 2 or not (code.isascii() and code.isalpha() and code.isupper()):
                raise ValueError(f'invalid country code at line {number}')
            last[width] = end
            yield width, first, end, code
    for width, end in last.items():
        if end + 1 != 1 << (8 * width):
            raise ValueError(f'incomplete {width}-byte address space')


def regions(source):
    private = {4: [], 16: []}
    for block in map(ip_network, PRIVATE.split()):
        private[len(block.network_address.packed)].append(
            (int(block.network_address), int(block.broadcast_address)))
    for width, first, end, code in rows(source):
        blocks = private[width]
        # A private block may span multiple rows. Leave its tail for the next row.
        while first <= end and blocks and blocks[0][0] <= end:
            lo, hi = blocks[0]
            if first < lo:
                yield width, first, lo - 1, code
            yield width, max(first, lo), min(hi, end), 'PRIVATE'
            first = hi + 1
            if hi <= end:
                blocks.pop(0)
        if first <= end:
            yield width, first, end, code


def coalesce(ranges):
    pending = None
    for width, first, end, code in ranges:
        if pending:
            size, left, right, label = pending
            if size == width and code == label and first == right + 1:
                first = left
            else:
                yield pending
        pending = width, first, end, code
    if pending:
        yield pending


def varint(value):
    buf = bytearray()
    while value >= 128:
        buf.append(128 | (value & 127))
        value >>= 7
    buf.append(value)
    return buf


def build(source):
    # https://github.com/MetaCubeX/mihomo/blob/v1.19.35/component/geodata/router/config.proto
    entries = {}
    count = 0
    for width, first, end, code in coalesce(regions(source)):
        if code not in entries:
            entries[code] = bytearray([10, len(code)]) + code.encode('ascii')
        entry = entries[code]
        while first <= end:
            # Largest aligned power of two which fits in the remaining range.
            aligned = (first & -first).bit_length() - 1 if first else width * 8
            power = min(aligned, (end - first + 1).bit_length() - 1)
            prefix = width * 8 - power
            # GeoIP.cidr field 2, CIDR.ip field 1, CIDR.prefix field 2.
            entry.extend((18, width + 4 + (prefix == 128), 10, width))
            entry.extend(first.to_bytes(width, 'big'))
            entry.append(16)
            if prefix == 128:
                entry.extend((128, 1))
            else:
                entry.append(prefix)
            first += 1 << power
            count += 1
    encoded = bytearray()
    for code, entry in sorted(entries.items()):
        encoded.append(10)
        encoded.extend(varint(len(entry)))
        encoded.extend(entry)
    print(f'Entries: {len(entries)}, CIDRs: {count}, bytes: {len(encoded)}')
    return encoded


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    data = build(args.source)
    with args.output.open('xb') as target:
        target.write(data)
    print(f'{hashlib.sha256(data).hexdigest()}  {args.output.name}')
