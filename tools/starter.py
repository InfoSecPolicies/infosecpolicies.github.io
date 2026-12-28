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

"""Copy one set of blank Word templates to a new, non-public directory."""
import argparse,csv,shutil
from pathlib import Path
base=Path(__file__).resolve().parents[1]
def rows(name):
 with (base/'registers'/name).open(encoding='utf-8',newline='') as f:return list(csv.DictReader(f))
sets={r['set']:r['ids'].split() for r in rows('starter-sets.csv')}
docs={r['id']:r['word'] for r in rows('control-matrix.csv')}
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('profile',choices=sets)
parser.add_argument('destination',type=Path)
a=parser.parse_args()
dst=a.destination.expanduser().resolve()
if dst==base or base in dst.parents:parser.error('Select a private location outside this repository.')
if dst.exists():parser.error('Choose a new directory to avoid overwriting an existing set.')
sources=[]
for k in sets[a.profile]:
 f=(base/docs[k]).resolve()
 if base not in f.parents or f.suffix!='.docx' or not f.is_file():parser.error('Invalid template path for '+k)
 sources.append((f,k+'-'+f.name))
dst.mkdir(mode=0o700,parents=True)
for f,name in sources:shutil.copyfile(f,dst/name)
for name in ['local-decisions.csv','evidence-register.csv','exercise-log.csv','runbook.txt']:
 shutil.copyfile(base/'registers'/name,dst/name)
shutil.copyfile(base/'LICENSES'/'CC-BY-4.0.txt',dst/'CC-BY-4.0.txt')
(dst/'ATTRIBUTION.txt').write_text(
    'Cybersecurity Policies and SOPs, template edition 1.0\n'
    '© 2026 Cybersecurity Policies and SOPs contributors\n'
    'Creative Commons Attribution 4.0 International (CC BY 4.0)\n'
    'https://creativecommons.org/licenses/by/4.0/\n'
    'See CC-BY-4.0.txt for the full licence and disclaimer.\n'
    'When sharing an adaptation, keep the supplied credit and notices, link to the licence and identify your changes.\n',
    encoding='utf-8')
print('Copied',len(sources),'Word drafts, four working aids and two licence files to',dst)
