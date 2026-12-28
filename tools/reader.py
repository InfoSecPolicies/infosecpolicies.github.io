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

"""Regenerate the portable HTML edition from Cybersecurity_Master.md using Pandoc 3."""
import html
import re
import hashlib
import subprocess
from master import load, ROOT, MASTER

def generate():
    text, records, blocks = load()
    pieces = [text.split('<!-- BEGIN ',1)[0].rsplit('## Organisation policies · Full text',1)[0]]
    keys = list(blocks)
    for pos, key in enumerate(keys):
        spec = blocks[key]
        links = ['[All documents](#catalogue)']
        if pos:
            links.insert(0, '[Previous · '+keys[pos-1]+'](#'+keys[pos-1].lower()+')')
        if pos+1 < len(keys):
            links.append('[Next · '+keys[pos+1]+'](#'+keys[pos+1].lower()+')')
        pieces.append(spec+'\n\n---\n\n'+' · '.join(links))
    pieces.append('## Appendices\n\n'+text.split('\n## Appendices\n',1)[1].strip())
    divider = '<!-- SPLIT-DOCUMENT -->'
    body = ('\n\n'+divider+'\n\n').join(pieces)
    body = re.sub(r'<a name="([a-z0-9-]+)"></a>', r'<div id="\1"></div>', body)
    output = subprocess.run(['pandoc','--sandbox','--quiet','--from=gfm-gfm_auto_identifiers-yaml_metadata_block-autolink_bare_uris',
        '--to=html5','--wrap=none','--no-highlight'],input=body,encoding='utf-8',stdout=subprocess.PIPE,check=True).stdout
    groups = output.split(divider)
    if len(groups) != len(pieces):
        raise ValueError('Conversion did not preserve the document boundaries')
    edition = re.search(r'^\*\*Version ([0-9]+(?:\.[0-9]+)+)\*\*', text, re.M)
    if not edition:
        raise ValueError('Missing master document version')
    parts = []
    links = []
    for i, (key, fragment) in enumerate(zip(['overview']+keys+['appendices'], groups)):
        record = records.get(key)
        kind = record['type'] if record else ''
        target = key.lower() if record else key
        row = '<section data-key="'+target+'" data-kind="'+kind+'"'
        if not record:
            row += ' id="'+target+'"'
        row += '>'
        if record:
            title = html.escape(record['title'])
            label = html.escape(record['audience'])
            fragment = fragment.replace('<h3>', '<h1>', 1).replace('</h3>', '</h1>', 1)
            row += '<div class="meta"><b>'+label+'</b><a download href="'+html.escape(record['word'])+'">Editable Word ↓</a></div>'
            links.append('<a href="#'+target+'"><b>'+key+'</b><span>'+title+'</span></a>')
        else:
            row += '<div class="meta"><b>'+('Collection' if i==0 else 'Contributor resources')+'</b><a href="Cybersecurity_Master.md" download>Master file ↓</a></div>'
        fragment = fragment.replace('<table>', '<div class="scroll" tabindex="0"><table>').replace('</table>','</table></div>')
        fragment = re.sub(r'<a href="(https?://)', r'<a rel="noopener noreferrer" target="_blank" href="\1',fragment)
        parts.append(row+fragment+'</section>')
    mit=(ROOT/'LICENSES/MIT.txt').read_text(encoding='utf-8').strip()
    fingerprint=hashlib.sha256(MASTER.read_bytes()).hexdigest()
    result = TEMPLATE.replace('@@VERSION@@',edition.group(1)).replace('@@MIT@@',mit).replace('@@DIGEST@@',fingerprint)
    result = result.replace('@@LINKS@@','\n'.join(links)).replace('@@ARTICLES@@','\n'.join(parts))
    (ROOT/'index.html').write_bytes(result.encode('utf-8'))
    print('Built index.html with',len(keys),'documents and supporting appendices.')

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="source-sha256" content="@@DIGEST@@">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<!-- Generated from Cybersecurity_Master.md. Document text is CC BY 4.0.
The embedded reader software is distributed under the following terms.
@@MIT@@
-->
<title>Cybersecurity policies and SOPs</title>
<style>
:root{--ink:#172f44;--muted:#486171;--sea:#05665f;--blue:#0f587a;--rule:#d8e3e8;--pale:#e8f5f1;--bar:64px;--rail:clamp(19rem,26vw,24rem);scroll-padding-top:calc(var(--bar) + 14px)}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);font:16px/1.64 system-ui,sans-serif;background:#fff}
a{color:var(--blue);text-underline-offset:.2em}
a:hover{color:var(--sea)}
button,select,input{font:inherit;color:inherit;min-width:0}
button,select{cursor:pointer}
:focus-visible:not(main){outline:3px solid #d58932;outline-offset:2px}
header{position:sticky;top:0;background:#102f45;color:#fff;display:flex;gap:16px;align-items:center;height:var(--bar);padding:0 24px;z-index:5}
header a{color:inherit;font-weight:680;text-decoration:none;font-size:1.06rem;letter-spacing:-.025em}
header a:hover{color:#bcf0e5}
header small{font-size:.73rem;letter-spacing:.11em;color:#a7ded6;border-left:1px solid #678493;padding-left:16px}
header button{margin-left:auto;color:white;border:1px solid #8198a6;background:none;border-radius:6px;padding:5px 12px;font-size:.86rem}
#menu{display:none}
aside{background:#f6f9fa;border-right:1px solid var(--rule);position:fixed;top:var(--bar);left:0;bottom:0;width:var(--rail);display:flex;flex-direction:column;z-index:4}
.panel{padding:20px 18px 10px;border-bottom:1px solid var(--rule)}
.quick{display:flex;gap:14px;font-size:.89rem;margin-bottom:14px;font-weight:650}
input,select{background:white;width:100%;padding:9px 10px;border:1px solid #b1c5cf;border-radius:6px;line-height:1.4;font-size:.92rem;margin-bottom:9px}
#status{color:var(--muted);font-size:.8rem;font-weight:600}
nav{overflow:auto;padding:6px 9px 16px;overscroll-behavior:contain}
nav a{padding:12px 10px;display:grid;grid-template-columns:60px 1fr;gap:7px;line-height:1.42;font-size:.875rem;color:var(--ink);text-decoration:none;border-bottom:1px solid var(--rule);border-radius:4px}
nav b{font-size:.77rem;line-height:1.65;color:var(--sea)}
nav a:hover{background:#ebf1f4}
nav a[aria-current]{background:#d9eee9;box-shadow:inset 3px 0 var(--sea)}
[hidden]{display:none!important}
main{margin-left:var(--rail);padding:36px clamp(22px,4vw,68px) 80px;overflow-wrap:anywhere}
section,footer{max-width:64rem;margin:auto;min-width:0}
.meta{display:flex;justify-content:space-between;gap:10px;align-items:center;border-bottom:2px solid #1e786f;padding-bottom:12px;color:var(--sea);line-height:1.4}
.meta b{font-size:.73rem;letter-spacing:.13em;text-transform:uppercase}
.meta a{font-size:.85rem;color:var(--sea);font-weight:650;flex-shrink:0}
h1,h2,h3,h4,h5,h6{line-height:1.22;letter-spacing:-.025em;margin:1.7em 0 .63em;text-wrap:balance}
h1{font:700 clamp(2rem,3.3vw,3.1rem)/1.12 Georgia,serif;letter-spacing:-.035em;margin:.53em 0 .4em}
h2{border-top:1px solid var(--rule);padding-top:.9em;font-size:1.67rem}
h3{font-size:1.42rem;color:#0c635e}
h4{font-size:1.3rem}
h5,h6{font-size:1.06rem;color:var(--sea)}
p{margin:.95em 0}li{margin:.36em 0}ul,ol{padding-left:1.6em}
section h1+p{font-size:.94rem;color:var(--muted)}
section h1+p+p{font-size:.89rem}
section[data-kind=""] h1+p{color:var(--sea)}
.scroll{max-width:100%;overflow-x:auto;margin:1em 0 1.5em}
table{border-collapse:collapse;width:100%;font-size:.91rem;line-height:1.53;text-align:left}
th,td{padding:10px 13px;border:1px solid var(--rule);vertical-align:top;min-width:8rem}
th{background:#e4efef;font-size:.84rem;color:#164651;font-weight:700}
tr:nth-child(even) td{background:#f7f9fa}
#overview table td:first-child,#overview table th:first-child{min-width:6rem}
#overview table td:last-child{min-width:10rem}
blockquote{border-left:4px solid #218078;background:var(--pale);margin:1.2rem 0;padding:.25rem 1.2rem}
pre{padding:18px;background:#102f45;color:#ecf4f6;overflow-x:auto;border-radius:7px;font-size:.89rem;line-height:1.5}
code{font-family:ui-monospace,monospace;font-size:.92em}
hr{margin:2rem 0 1rem;border:none;border-top:1px solid var(--rule)}
footer{border-top:1px solid var(--rule);padding-top:18px;margin-top:45px;font-size:.84rem;color:var(--muted)}
@media(max-width:850px){
 :root{--bar:57px}header{padding:0 14px;gap:10px}header a{font-size:.94rem}
 header small,.print{display:none}#menu{display:block}
 aside{display:none;width:min(100%,27rem);box-shadow:2px 9px 24px #0c293932}
 body.menu-open aside{display:flex}
 main{margin:0;padding:24px 18px 55px}th,td{padding:9px}.meta b{font-size:.67rem}h1{font-size:2rem}
}
@media print{header,aside,.meta a{display:none!important}main{margin:0;padding:0}body{font-size:10pt}pre{white-space:pre-wrap;color:black;background:white}table{font-size:8pt}td,th{min-width:0!important}tr{break-inside:avoid}h2,h3,h4,h5{break-after:avoid}.scroll{overflow:visible}}
</style>
</head>
<body>
<header><a href="#overview">Cybersecurity policies &amp; SOPs</a><small>VERSION @@VERSION@@</small>
<button type="button" class="print">Print section</button><button type="button" id="menu" aria-expanded="false" aria-controls="sidebar">Browse</button></header>
<aside id="sidebar">
<div class="panel">
<div class="quick"><a href="#overview">Overview</a><a href="#starter-sets">Starter sets</a><a href="#appendices">Appendices</a></div>
<input id="query" type="search" placeholder="Search ID, title or text" aria-label="Find a document by ID, title or text">
<select aria-label="Filter by document type" id="kind">
<option value="">All document types</option><option value="Policy">Policies</option><option value="SOP">SOPs</option><option value="Guide">Reference guides</option>
</select><div role="status" id="status"></div></div>
<nav aria-label="Document catalogue">@@LINKS@@</nav>
</aside>
<main id="main" tabindex="-1">
@@ARTICLES@@
<footer>© 2026 Cybersecurity Policies and SOPs contributors · <a href="#reuse">CC BY 4.0 and attribution</a> · <a href="#overview">Back to overview</a></footer>
</main>
<script>
"use strict";
const get=id=>document.getElementById(id);
const sections=Array.from(document.querySelectorAll('section[data-key]'));
const query=get('query'), kind=get('kind'), menu=get('menu');
const clean=s=>s.toLowerCase().replace(/\s+/g,' ').trim();
const docs=Array.from(document.querySelectorAll('nav a')).map(link=>{
 const key=link.hash.slice(1), s=get(key).closest('section');
 return {key, link, s, title:clean(link.textContent), body:clean(s.textContent)};
});
function search(){
 const q=clean(query.value);
 let n=0;
 const exact=docs.some(d=>d.key===q);
 for(const d of docs){
   const match=(!kind.value||kind.value===d.s.dataset.kind)&&(exact?d.key===q:(!q||d.body.includes(q)||d.title.includes(q)));
   d.link.hidden=!match;
   if(match)n++;
 }
 get('status').textContent=n?n+' of '+docs.length+' documents':'No matches. Change the search or filter.';
}
function toggle(show){
 document.body.classList.toggle('menu-open',show);
 menu.setAttribute('aria-expanded',String(show));
 menu.textContent=show?'Close':'Browse';
}
function route(){
 const target=get(location.hash.slice(1))||get('overview');
 const current=target.closest('section[data-key]')||get('overview');
 for(const s of sections)s.hidden=s!==current;
 for(const d of docs){
   if(d.s===current)d.link.setAttribute('aria-current','page');
   else d.link.removeAttribute('aria-current');
 }
 toggle(false);
 document.title=(current.querySelector('h1,h2')?.textContent||'Cybersecurity')+' | Version @@VERSION@@';
 get('main').focus({preventScroll:true});
 if(current===target||target.id===current.dataset.key)window.scrollTo(0,0);
 else target.scrollIntoView({block:'start'});
 const selected=document.querySelector('nav a[aria-current]');
 if(selected&&!selected.hidden) selected.scrollIntoView({block:'nearest'});
}
window.addEventListener('hashchange',route);
document.addEventListener('click',e=>{
 const a=e.target.closest('a[href^="#"]');
 if(a&&a.hash===location.hash){e.preventDefault();route()}
});
menu.addEventListener('click',()=>toggle(!document.body.classList.contains('menu-open')));
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&document.body.classList.contains('menu-open')){toggle(false);menu.focus()}});
document.querySelector('.print').addEventListener('click',()=>window.print());
query.addEventListener('input',search);
kind.addEventListener('change',search);
query.addEventListener('keydown',e=>{if(e.key==='Enter')document.querySelector('nav a:not([hidden])')?.click()});
search();route();
</script>
</body></html>
"""

if __name__ == '__main__':
    generate()
