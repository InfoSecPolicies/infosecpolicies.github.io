# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Cybersecurity Policies and SOPs contributors
#
# MIT License
#
# Copyright (c) 2026 Cybersecurity Policies and SOPs contributors
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.

"""Extract the registered templates from the single Markdown source."""
from pathlib import Path
import csv
import re

ROOT = Path(__file__).resolve().parents[1]
MASTER = ROOT / 'Cybersecurity_Master.md'
BLOCK = re.compile(r'^<!-- BEGIN ([A-Z]+-\d+) -->\n\n(.*?)\n\n<!-- END \1 -->$', re.M | re.S)
ANCHOR = re.compile(r'^<a name="([a-z0-9-]+)"></a>\n\n', re.M)

def load():
    with (ROOT/'registers/control-matrix.csv').open(encoding='utf-8',newline='') as f:
        records = list(csv.DictReader(f))
    text = MASTER.read_text(encoding='utf-8')
    matches = BLOCK.findall(text)
    if [m[0] for m in matches] != [r['id'] for r in records] or len(matches) != len(dict(matches)):
        # The register order may differ from the reading order.
        if len(matches) != len(records) or len(matches) != len(dict(matches)) or set(dict(matches)) != {r['id'] for r in records}:
            raise ValueError('Master sections and control matrix disagree')
    return text, {r['id']: r for r in records}, dict(matches)

def word_jobs(selected):
    text, records, blocks = load()
    jobs = []
    for key in dict.fromkeys([x.upper() for x in selected] or blocks):
        if key not in blocks:
            raise SystemExit('Unknown document ID ' + key)
        path = (ROOT/records[key]['word']).resolve()
        if ROOT not in path.parents or path.suffix != '.docx':
            raise ValueError('Unsafe Word path for ' + key)
        body = ANCHOR.sub('', blocks[key])
        body = body.replace('### ' + key + ' · ', '# ', 1)
        pieces = body.split(chr(96) * 3)
        if len(pieces) % 2 == 0:
            raise ValueError('Unclosed code block in ' + key)
        for i in range(0, len(pieces), 2):
            pieces[i] = re.sub(r'^##(##+ )', r'\1', pieces[i], flags=re.M)
        path.parent.mkdir(exist_ok=True, parents=True)
        jobs.append((path, (chr(96) * 3).join(pieces) + '\n'))
    return jobs
