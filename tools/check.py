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

"""Read-only offline release checks. No network or additional packages required."""
from pathlib import Path
import csv,hashlib,re,zipfile,sys
import xml.etree.ElementTree as ET
from urllib.parse import unquote
root=Path(__file__).resolve().parents[1]
def rows(f):
 with (root/'registers'/f).open(encoding='utf-8',newline='') as fp:return list(csv.DictReader(fp))
def check(ok,msg):
 if not ok:raise ValueError(str(msg))
def local_link(p,d):
 dst=(p.parent/unquote(d)).resolve()
 check(root in dst.parents and dst.is_file(),(p,d))
 return dst
credit='© 2026 Cybersecurity Policies and SOPs contributors'
cc='https://creativecommons.org/licenses/by/4.0/'
mit=(root/'LICENSES/MIT.txt').read_text(encoding='utf-8').strip()
check('Section 8 -- Interpretation.' in (root/'LICENSES/CC-BY-4.0.txt').read_text(encoding='utf-8'),'CC BY text missing')
for f in (root/'tools').glob('*.py'):
 text=f.read_text(encoding='utf-8')
 check('# SPDX-License-Identifier: MIT' in text and all('# '+s in text for s in mit.splitlines() if s),f)
from master import load, MASTER, ANCHOR
from reader import SITE, CAPTIONS, REPO
content, records, blocks = load()
main = root/'README.rst'
landing = main.read_text(encoding='utf-8')
offline = (root/'index.html').read_text(encoding='utf-8')
misc = {'.git','.venv','__pycache__','.private'}
def published(f):
 return f.is_file() and not f.is_symlink() and not set(f.relative_to(root).parts) & misc
check([f for f in root.rglob('*.md') if published(f)]==[MASTER], 'Expected a single Markdown file')
check(hashlib.sha256(MASTER.read_bytes()).hexdigest() in offline, 'Rebuild index.html')
anchors=ANCHOR.findall(content)
check(len(anchors)==len(set(anchors)), 'Duplicate anchors')
check(content.count(chr(96)*3)%2==0, 'Unclosed code')
refs=0
def checklink(u):
 global refs
 if u.startswith(('https://','http://')): return
 dst,_,fragment=u.partition('#')
 q=local_link(main,dst) if dst else MASTER
 if fragment:check(q==MASTER and fragment in anchors, u)
 refs+=1
for link in re.findall(r'\]\(([^)\n]+)\)',content):
 checklink(link)
check((root/'assets/cover.png').is_file() and 'assets/cover.png' in landing, 'Missing cover')
check((root/'assets/social.png').stat().st_size<1000000 and SITE+'assets/social.png' in offline, 'Social preview')
# Counts are also printed in the v1.0 graphics. Flag changes before publication.
from collections import Counter
check(Counter(r['audience'] for r in records.values())=={
 'Organisation policies':29,'Organisation SOPs':15,'Household policies':7,
 'Household SOPs':3,'Business policies':4,'Reference guides':5},
 'Update the collection graphic, README labels and expected counts for this edition.')
check(Counter(r['type'] for r in records.values())=={'Policy':40,'SOP':18,'Guide':5},
 'Refresh the type labels and graphs for the new edition.')
check('assets/directory.png' in landing,'Missing distribution chart')
indexes={main:landing}
for record in records.values():
 folder=(root/record['word']).parent/'README.rst'
 if folder not in indexes:indexes[folder]=folder.read_text(encoding='utf-8')
htmlids=re.findall(r'\sid="([^"]+)"',offline)
check(len(htmlids)==len(set(htmlids)) and set(anchors)<=set(htmlids),'HTML anchors')
# The reader also provides task links that are not part of the master document.
for output in [offline,*indexes.values()]:
 check(not re.search(r'(?:/archive/|/zipball/|/tarball/|\.zip\b|download all|Cybersecurity_Master\.md[">])',output,re.I), 'Combined download link in the public interface')
check(len(re.findall('class="card" data-key=', offline))==len(records),'Card count')
for rf,body in indexes.items():
 for src in re.findall(r'(?m)^\.\. (?:\|[^|]+\| )?image:: (\S+)$',body):
  local_link(rf,src)
 targets=re.findall(r'(?m)^\s+:target: (\S+)$',body)
 for link in targets+re.findall(r'<([^>]+)>'+chr(96)+'__',body):
  if link.startswith(REPO+'/blob/main/'):
   link=link[len(REPO+'/blob/main/'):]
  if link.startswith(SITE):
   link=link[len(SITE):]
   if not link:continue
   if link.startswith('#'):
    check(link[1:] in htmlids,(rf,link))
    refs+=1
    continue
  if link.endswith('/') and not link.startswith('https://'):
   local_link(rf,link+'README.rst')
  else:checklink(link)
for link in re.findall(r'<a [^>]*?href="([^"]+)"',offline):
 if link.startswith('#'):check(link[1:] in htmlids,link)
 elif not link.startswith(('https://','http://')):local_link(main,link)
docs=list(records.values())
ids=set(records)
check(len(ids)==len(docs)==len(blocks),'ID collision')
check(len({r['markdown'] for r in docs})==len(docs),'Duplicate path')
for r in docs:
 k=r['id']
 check(r['markdown']==MASTER.name+'#'+k.lower(),k)
 checklink(r['markdown'])
 w=local_link(main,r['word'])
 t=blocks[k]
 check('### '+k+' · '+r['title']+'\n' in t and ('**'+k+'**') in t and '#### Revision history' in t,k)
 check(credit in t and '[CC BY 4.0]('+cc+')' in t,k)
 cat=indexes[w.parent/'README.rst']
 check('<'+SITE+'#'+k.lower()+'>' in cat and '<'+SITE+r['word']+'>' in cat,k)
 check(CAPTIONS[k] in cat and 'href="'+r['word']+'"' in offline,k)
 for j in r['related IDs'].split(', '):check(j in ids and ('['+j+' · ') in t and '](#'+j.lower()+')' in t,(k,j))
 for suffix in ('','-start','-forms'):check(k.lower()+suffix in ANCHOR.findall(t), k+suffix)
 if r['type']!='Guide':check('#### Annexure T' in t and r['measure or check'] in t,k)
 with zipfile.ZipFile(w) as z:
  check(z.testzip()==None,w)
  check(not any('vbaproject' in name.lower() or name.startswith('word/embeddings/') for name in z.namelist()),w)
  doc=ET.fromstring(z.read('word/document.xml'))
  chars=''.join(i.text or '' for i in doc.findall('.//{*}t'))
  check(k in chars and r['title'] in chars and 'Revision history' in chars,w)
  check(credit in chars and 'CC BY 4.0' in chars and cc in z.read('word/_rels/document.xml.rels').decode(),w)
  check(credit in z.read('word/footer1.xml').decode() and cc in z.read('word/_rels/footer1.xml.rels').decode(),w)
  for p in doc.findall('.//{*}p'):
   label=''.join(x.text or '' for x in p.findall('.//{*}t'))
   if re.match('^Annexure [A-Z] [–-]',label) and p.find('./{*}pPr/{*}pStyle') is not None:
    check(p.find('./{*}pPr/{*}pageBreakBefore') is not None,(w,label))
for row in rows('starter-sets.csv'):check(set(row['ids'].split())<=ids,row)
for row in rows('topic-coverage.csv'):
 targets=row['delivered ID'].split(' / ')
 paths=row['canonical path'].split(' / ')
 check(set(targets)<=ids and paths==[records[t]['markdown'] for t in targets],row)
for row in rows('source-map.csv'):
 k=row['destination']
 check(k=='All' or (k in ids and row['canonical path']==records[k]['markdown']),row)
 checklink(row['canonical path'])
check({r['word'] for r in docs}=={f.relative_to(root).as_posix() for f in root.rglob('*.docx') if published(f)},'Word file missing from index')
marker=root/'.nojekyll'
check(marker.is_file() and not marker.is_symlink() and marker.stat().st_size==0, 'Expected an empty .nojekyll at the repository root')
manifest=root/'SHA256SUMS'
listed=set()
for line in manifest.read_text(encoding='utf-8').splitlines():
 digest,filename=line.split('  ',1)
 check(hashlib.sha256(local_link(main,filename).read_bytes()).hexdigest()==digest,filename)
 listed.add(filename)
files={f.relative_to(root).as_posix() for f in root.rglob('*') if published(f) and f.name!='SHA256SUMS' and (f.suffix in {'.md','.py','.docx','.csv','.txt','.html','.rst','.svg','.png','.ttf'} or f.name in {'.gitattributes','.gitignore','.nojekyll'})}
check(listed==files,'Manifest and files differ: '+str(files^listed))
print('OK. One master,',len(docs),'templates,',refs,'local references,',len(rows('topic-coverage.csv')),'planned topics,',len(rows('starter-sets.csv')),'starter sets and',len(listed),'file digests.')
