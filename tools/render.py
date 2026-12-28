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

"""Render the library's Markdown subset as editable Word files. Python 3.10+, python-docx 1.2."""
from pathlib import Path
import html,re,sys,os
from docx import Document
from docx.oxml import OxmlElement as OE
from docx.oxml.ns import qn
from docx.shared import Pt,Mm,RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH as A
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT as V
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.text.run import Run
from concurrent.futures import ProcessPoolExecutor
from master import word_jobs
navy='163651'
blue='1F4E79'
teal='0A635D'
def col(x):return RGBColor.from_string(x)
def node(tag,**attrs):
 x=OE('w:'+tag)
 for k,v in attrs.items():x.set(qn('w:'+k),str(v))
 return x
def size(r,n,b=False,color=None,font=None):
 r.font.size=Pt(n);r.bold=b
 if color:r.font.color.rgb=col(color)
 if font:r.font.name=font
 return r
def field(p,k):
 p._p.append(node('fldSimple',instr=k))
def addlink(p,label,dest,n):
 if re.fullmatch(r'#[a-z]+-\d+',dest) or not dest.startswith(('#','https://','http://')):
  size(p.add_run(label),n,False,navy)
  return
 h=node('hyperlink')
 if dest.startswith('#'):h.set(qn('w:anchor'),dest[1:])
 else:h.set(qn('r:id'),p.part.relate_to(dest,RT.HYPERLINK,is_external=True))
 u=node('r');h.append(u);p._p.append(h);r=Run(u,p);r.text=label
 size(r,n,False,blue);r.underline=True
def inline(p,x,n=12,b=False,color=None):
 x=html.unescape(x.replace('<br>','\n'))
 for part in re.split(r"(\[[^\]\n]+\]\([^\s)]+\)|\*\*[^*]+\*\*)",x):
  if not part:continue
  if re.fullmatch(r"\[[^\]]+\]\([^\s)]+\)",part):addlink(p,*part[1:-1].split('](',1),n)
  elif part.startswith('**') and part.endswith('**'):size(p.add_run(part[2:-2]),n,True,blue)
  else:size(p.add_run(part),n,b,color)
def fmt(p,bef=0,aft=5,sp=1.10,align=A.LEFT):
 f=p.paragraph_format;f.space_before=Pt(bef);f.space_after=Pt(aft);f.line_spacing=sp;p.alignment=align
 return f
def parse(t):
 blocks=re.split(r'\n\s*\n',t.strip())
 # Keep explicit code fences together even if a command block contains empty lines.
 out=[];buffer=None
 for v in blocks:
  if buffer is not None:v=buffer+'\n\n'+v
  if v.startswith('```') and not v.endswith('```'):buffer=v;continue
  buffer=None;out.append(v)
 return out
def table(d,x,ann):
 rows=[[a.strip() for a in line.strip()[1:-1].split('|')] for line in x.splitlines() if line.startswith('|')]
 rows.pop(1);n=len(rows[0]);assert all(len(u)==n for u in rows),x[:130]
 h=rows[0][0].lower();widths={2:[.34,.66],3:[.35,.27,.38],4:[.21,.29,.25,.25],5:[.18,.22,.2,.2,.2],6:[.15,.17,.17,.17,.17,.17]}[n]
 if n==2 and (ann or 'particular' in h or 'field' in h or h in ['check','record','local record']):widths=[.46,.54]
 if n==2 and h in ['term','term / abbreviation','role','abbreviation','control','decision','trigger']:widths=[.303,.697]
 if n==3 and h in ['check','control check']:widths=[.48,.16,.36]
 if n==4 and h=='version':widths=[.15,.18,.414,.256]
 if n==5 and h=='s. no.':widths=[.079,.49,.08,.08,.271]
 if n==4 and h=='no.':widths=[.08,.46,.16,.3]
 t=d.add_table(rows=0,cols=n);t.autofit=False;t.style='Table Grid'
 pr=t._tbl.tblPr; borders=node('tblBorders')
 for edge in ['top','bottom','left','right','insideH','insideV']: borders.append(node(edge,val='single',sz=5,color='BED0DB'))
 pr.append(borders)
 for cell,w in zip(t.columns,widths):cell.width=Mm(159.2*w)
 for idx,line in enumerate(rows):
  row=t.add_row();props=row._tr.get_or_add_trPr();props.append(node('cantSplit'))
  if idx==0:props.append(node('tblHeader'))
  elif line.count('')>=1:props.append(node('trHeight',val=530 if ann else 460,hRule='atLeast'))
  for j,(v,cell,w) in enumerate(zip(line,row.cells,widths)):
   cell.width=Mm(159.2*w);cell.vertical_alignment=V.CENTER
   cell._tc.get_or_add_tcPr().append(node('shd',fill=(blue if idx==0 else ('F2F6F9' if idx%2==0 else 'FFFFFF'))))
   pad=2 if d.core_properties.keywords=='REF-03' and not ann else 4
   p=cell.paragraphs[0];f=fmt(p,pad,pad,1.05);f.keep_with_next=idx==0
   pts=(11.5 if n==2 else 11 if n<4 else 10.5)
   inline(p,v,pts,bool(not idx),'FFFFFF' if idx==0 else None)
def number(k):return re.match(r'^\d+\.',k)
def word(job):
 path,text=job;parts=parse(text)
 title=parts[0][2:];key=parts[1].split('**')[1];ref=key.startswith('REF')
 d=Document();sec=d.sections[0];sec.page_height=Mm(297);sec.page_width=Mm(210)
 sec.top_margin=sec.bottom_margin=sec.left_margin=sec.right_margin=Mm(25.4)
 sec.header_distance=sec.footer_distance=Mm(12.7)
 p=sec.header.paragraphs[0];fmt(p,0,2,1)
 size(p.add_run(f'{key}     /     {("REFERENCE GUIDE" if ref else "SECURITY MANAGEMENT")}                                  DRAFT     ·     1.0'),9,True,blue)
 border=node('pBdr');border.append(node('bottom',val='single',sz=8,space=5,color=blue));p._p.get_or_add_pPr().append(border)
 p=sec.footer.paragraphs[0];fmt(p,0,0,1,A.CENTER);size(p.add_run(f'{key}    ·    Local approval pending      |      Page '),9,False,blue);field(p,'PAGE');size(p.add_run(' of '),9);field(p,'NUMPAGES')
 p=sec.footer.add_paragraph();fmt(p,1,0,1,A.CENTER)
 size(p.add_run('© 2026 Cybersecurity Policies and SOPs contributors    ·    '),9,False,navy)
 addlink(p,'CC BY 4.0','https://creativecommons.org/licenses/by/4.0/',9)
 ar=d.styles['Normal'];ar.font.name='Times New Roman';ar.font.size=Pt(12)
 ar.element.get_or_add_rPr().append(node('lang',val='en-IN'))
 pf=ar.paragraph_format;pf.space_after=Pt(6);pf.line_spacing=1.15;pf.alignment=A.JUSTIFY;pf.widow_control=True
 for k in [1,2,3]:
  st=d.styles['Heading '+str(k)];st.font.name='Times New Roman';st.font.size=Pt([16,13,12][k-1]);st.font.color.rgb=col(blue if k==1 else navy);st.font.bold=True
  ff=st.paragraph_format;ff.keep_with_next=True;ff.keep_together=True;ff.space_before=Pt(9);ff.space_after=Pt(5);ff.line_spacing=1.05;ff.alignment=A.LEFT
  for el in list(st.element.get_or_add_rPr().findall(qn('w:rFonts'))):
   for x in list(el.attrib):
    if x.endswith('Theme'):del el.attrib[x]
 prop=d.core_properties;prop.author='Cybersecurity Policies and SOPs contributors';prop.last_modified_by='';prop.title=title;prop.keywords=key;prop.comments='© 2026 Cybersecurity Policies and SOPs contributors. CC BY 4.0. https://creativecommons.org/licenses/by/4.0/';prop.subject='Editable draft for local adoption'
 for txt,n,bold,colour in [(parts[3],12,True,navy),(title,22,True,blue),(parts[1].splitlines()[0].replace('**',''),11,False,teal)]:
  p=d.add_paragraph();fmt(p,4,10,1.08,A.CENTER);size(p.add_run(txt),n,bold,colour)
 p=d.add_paragraph();fmt(p,0,8,1.0,A.CENTER)
 size(p.add_run('© 2026 Cybersecurity Policies and SOPs contributors   ·   '),10,False,navy)
 addlink(p,'CC BY 4.0','https://creativecommons.org/licenses/by/4.0/',10)
 heads=[v[3:] for v in parts if v.startswith('## ')];marks={h:'mark_'+str(i) for i,h in enumerate(heads)}
 ann=False;prev='';inlinks=False
 for v in parts[4:]:
  if v.startswith('## '):
   name=v[3:];ann=name.lower().startswith('annexure')
   new=(key in ('POL-26','POL-32') and name.startswith('20. ')) or ann or name.startswith(('1. ','Local ownership','Revision history')) or (ref and number(name))
   p=d.add_heading(name,level=1)
   if new:p.paragraph_format.page_break_before=True;p.paragraph_format.space_before=Pt(0)
   i=heads.index(name);p._p.insert(1,node('bookmarkStart',id=i,name=marks[name]));p._p.append(node('bookmarkEnd',id=i))
  elif v.startswith('### '):
   name=v[4:]
   if name=='Related documents' and not ref:
    p=d.add_heading('Contents',level=1);p.paragraph_format.page_break_before=True;p.paragraph_format.space_before=Pt(0)
    for h in heads[1:]:
     p=d.add_paragraph();fmt(p,0,1.5,1);addlink(p,h,'#'+marks[h],11.5)
   d.add_heading(name,level=2)
  elif v.startswith('| '):table(d,v,ann)
  elif v.startswith('```'):
   p=d.add_paragraph();f=fmt(p,4,6,1.04);f.keep_together=True;f.left_indent=Pt(4)
   p._p.get_or_add_pPr().append(node('shd',fill='EFF4F8'))
   size(p.add_run('\n'.join(v.splitlines()[1:-1])),10.5,False,navy,'Courier New')
  else:
   bullet=v.startswith('- ');v2=v[2:] if bullet else v
   p=d.add_paragraph(style='List Bullet' if bullet else 'Normal')
   sm=bullet and v.startswith('- [') or v.startswith('[') and '](http' in v or v.startswith('**Evidence**')
   if sm:fmt(p,1,3,1.03)
   elif bullet:fmt(p,0,4,1.10)
   elif prev.startswith('| '):p.paragraph_format.space_before=Pt(6)
   elif v.startswith(('1. ','2. ','3. ','4. ')) and 'Order of work' in parts[4:9]:p.alignment=A.LEFT
   if v.startswith('**Evidence**'):p.paragraph_format.keep_together=True
   inline(p,v2,11 if sm else 12)
  prev=v
 d.save(path.with_suffix('.docx'))
 return key

if __name__=='__main__':
 jobs=word_jobs(sys.argv[1:])
 with ProcessPoolExecutor(max_workers=min(4,os.cpu_count() or 1)) as pool:
  print('Rendered',len(list(pool.map(word,jobs))),'Word documents')
