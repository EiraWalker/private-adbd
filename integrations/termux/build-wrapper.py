#!/usr/bin/env python3
"""Build a fixed-profile Termux wrapper offline; never contact a device."""
import argparse
import os
from pathlib import Path
import re


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', choices=('phone', 'tablet'))
    parser.add_argument('output', type=Path, help='new file in a private output directory')
    parser.add_argument('--serial-file', type=Path, help='tablet only: verified serial plus LF')
    args = parser.parse_args()
    if (args.profile == 'tablet') != (args.serial_file is not None):
        parser.error('only the tablet profile requires --serial-file')

    source = Path(__file__).with_name('private-adbd').read_bytes()
    marker = b"readonly build_profile=phone build_serial=''\n"
    if source.count(marker) != 1:
        parser.error('unexpected wrapper source marker')
    if args.serial_file is not None:
        try:
            with args.serial_file.open('rb') as record:
                serial = record.read(130)
        except OSError:
            parser.error('cannot read the serial record')
        if not re.fullmatch(rb'[A-Za-z0-9._-]{1,128}\n', serial):
            parser.error('serial record must be 1–128 ASCII serial characters plus LF')
        # On direct execution Bash ignores inherited startup hooks/functions.
        interpreter = b'#!/data/data/com.termux/files/usr/bin/bash\n'
        if not source.startswith(interpreter):
            parser.error('unexpected wrapper interpreter')
        source = interpreter.rstrip(b'\n') + b' -p\n' + source[len(interpreter):]
        source = source.replace(marker, b"readonly build_profile=tablet build_serial='" + serial[:-1] + b"'\n")
    try:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
    except OSError as error:
        parser.error(f'cannot exclusively create output: {error.strerror}')
    with os.fdopen(fd, 'wb') as artifact:
        artifact.write(source)


if __name__ == '__main__':
    main()
