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

"""Update digests only for the reviewed distribution tree."""
from pathlib import Path
import hashlib
base=Path(__file__).resolve().parents[1]
files=sorted(f for f in base.rglob('*') if f.is_file() and not f.is_symlink() and f.name!='SHA256SUMS' and not set(f.relative_to(base).parts)&{'.git','.venv','__pycache__','.private'} and (f.suffix in {'.md','.py','.docx','.csv','.txt','.html','.rst','.svg','.png','.ttf'} or f.name in {'.gitattributes','.gitignore','.nojekyll'}))
(base/'SHA256SUMS').write_bytes(''.join(hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.relative_to(base).as_posix()+'\n' for f in files).encode('utf-8'))
