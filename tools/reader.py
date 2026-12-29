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

from pathlib import Path
import csv,base64
SITE='https://infosecpolicies.github.io/'
REPO='https://github.com/InfoSecPolicies/infosecpolicies.github.io'
CAPTIONS=dict(line.split(' ',1) for line in """POL-01 Set the scope of your security programme and assign owners for information, systems and risk decisions.
POL-02 Define who protects digital services, responds to alerts and reports progress to leadership.
POL-03 Decide how to score risks, choose safeguards and record who can accept the remaining risk.
POL-04 Track devices, applications and information from purchase or creation through disposal.
POL-05 Label information by sensitivity and set rules for storing, sending and disposing of it.
POL-06 Grant the right access when people join, change roles or leave. Schedule checks for unused permissions.
POL-07 Set sign-in rules for passwords, multi-factor authentication and account recovery.
POL-08 Separate administrator accounts from routine work and review elevated access.
POL-09 Explain what staff may do with work devices, internet access and organisational data.
POL-10 Set rules for suspicious email, attachments, browsing and sharing information online.
POL-11 Decide who can connect remotely and what checks a device must pass before connecting.
POL-12 Set the minimum protections for laptops, desktops and other devices that connect to work systems.
SOP-13 Prepare and check a server before putting it into service. Record approved exceptions and test the result.
POL-14 Separate sensitive systems, control connections and assign responsibility for network changes.
SOP-15 Review a firewall change, approve the business need and verify the rule after deployment.
POL-16 Prioritise reported vulnerabilities, assign remediation deadlines and verify closure.
SOP-17 Plan an update, test compatibility, deploy in stages and decide when to roll back.
SOP-18 Choose which events to collect, check for missing logs and route alerts to the right team.
POL-19 Define incident severity, reporting responsibilities and who can authorise containment and recovery.
SOP-20 Isolate affected devices, preserve relevant evidence and check that systems are safe to reconnect.
SOP-21 Coordinate containment, evidence preservation and recovery from a trusted backup after ransomware.
SOP-22 Record where evidence came from, protect original copies and document each transfer.
SOP-23 Choose a backup schedule and run a restore test to confirm that critical files can be recovered.
POL-24 Set recovery priorities and define how long services can be unavailable or lose recent data.
POL-25 Identify essential work, dependencies and temporary arrangements during an outage.
POL-26 Define which changes need approval, testing, a rollback plan and a follow-up review.
POL-27 Include security checks in software design, development, testing and release decisions.
POL-28 Protect sensitive database records and review administrator access, audit logs and backups.
POL-29 Assign responsibility for encryption, key storage, renewal, recovery and retirement.
POL-30 Decide when USB drives and other portable storage may be used, transferred or retired.
POL-31 Set responsibilities for cloud accounts, configuration, monitoring and data recovery.
POL-32 Check supplier risk before onboarding and manage access, incident reporting and contract exit.
POL-33 Decide how personal phones and laptops may access work data and what happens when a device is lost.
POL-34 Plan staff training, practise common decisions and measure what people can do after training.
SOP-35 Check retention requirements, approve disposal and document how storage media were sanitised.
POL-36 Set the audit mandate, independence requirements and reporting responsibilities for office systems.
SOP-36 Scope an office audit, sample evidence, report findings and retest corrective actions.
SOP-37 Define written authorisation, scope limits, stop conditions and reporting for an external assessment.
POL-38 Record why a safeguard needs an exception, who accepts the risk and when approval expires.
POL-39 Manage premises access, visitors, equipment handling and the security of restricted areas.
SOP-40 Check a supplier’s controls against the contract and follow up on unresolved findings.
SOP-41 Triage an incident report, assign a lead and coordinate reporting, recovery and handover.
BIZ-01 Select a common baseline for business systems, customer information and supplier access.
BIZ-02 Assign security tasks in a small team and protect payments, customer accounts and backups.
BIZ-03 Coordinate security responsibilities, escalation and evidence across departments or sites.
BIZ-04 Decide when business data may be shared, with whom and under which safeguards.
SOP-42 Assess threats to office operations, rank business impact and agree on actions with service owners.
SOP-43 Restore essential office services after a cyber incident and verify that staff can resume work.
HOM-01 Agree on household rules for devices, accounts, online payments and family backups.
HOM-02 Secure your router, cameras and smart devices. Review access when a device or household member changes.
HOM-03 Agree on privacy, account security and when a teenager should ask a trusted adult for help.
HOM-04 Use simple checks and trusted contacts to help someone handle suspicious calls and payment requests.
HOM-05 Agree before sharing family photos, identity documents or location data and review who can view them.
HOM-06 Review social media privacy, limit unwanted sharing and respond to impersonation.
HOM-07 Agree on the scope and privacy boundaries of a household security check.
HSP-01 List the accounts and devices your family depends on and decide which risks to address first.
HSP-02 Recover household accounts, devices and important files after an incident. Check what is safe to reconnect.
HSP-03 Check home Wi-Fi, devices, accounts and backups with permission, then record and retest fixes.
REF-01 Find Indian government sources on cybersecurity and data protection and check which requirements apply.
REF-02 Understand reporting options and what records to keep after online fraud, misuse or harassment in India.
REF-03 Turn CERT-In guidance into audit questions, evidence requests and follow-up checks.
REF-04 Enable Windows event logging, export native logs and verify the preserved copies.
REF-05 Configure Linux logging, preserve journal and audit records and verify copies for forensic review.""".strip().splitlines())
GROUPS={
    'Organisation policies':('org-policies','Office policies'),
    'Organisation SOPs':('org-sops','Office procedures'),
    'Business policies':('business','Business policies'),
    'Household policies':('home-policies','Household policies'),
    'Household SOPs':('home-sops','Household procedures'),
    'Reference guides':('guides','Reference guides')}
FEATURED=['POL-01','HSP-02','REF-03','SOP-21','BIZ-02','REF-04','HOM-07','SOP-36','REF-05','HOM-01','SOP-43','POL-07']
GROUP_INFO={
   'org-policies':'Access, devices, cloud services and governance',
   'org-sops':'Backups, incident response, audits and recovery',
   'business':'Security for small and growing businesses',
   'home-policies':'Family accounts, data sharing and smart devices',
   'home-sops':'Household risks, security checks and recovery',
   'guides':'Indian cyber law, CERT-In audits and forensic logs'}
# Compact catalogue labels. The documents and folder indexes retain their full titles.
CARD={k:(title,lead) for k,title,lead in (line.split('|') for line in """
POL-01|Information security|Define the scope of your programme and assign responsibility for risks.
POL-02|Cybersecurity|Assign responsibility for digital services, alerts and reporting.
POL-03|Risk management|Rate security risks and decide who can accept them.
POL-04|Asset management|Track devices, software and information from purchase to disposal.
POL-05|Data classification|Label sensitive information and set rules for sharing it.
POL-06|Access control|Update permissions when staff join, change roles or leave.
POL-07|Passwords & sign-in|Set rules for passwords, multi-factor authentication and recovery.
POL-08|Privileged access|Separate administrator accounts and review elevated permissions.
POL-09|Acceptable use|Define how staff can use work devices and data.
POL-10|Email & internet use|Set expectations for email, attachments and browsing.
POL-11|Remote access & VPN|Decide who can connect remotely and which devices qualify.
POL-12|Endpoint security|Set minimum safeguards for laptops and desktops.
SOP-13|Server hardening|Check the server configuration before it goes live.
POL-14|Network security|Separate sensitive systems and control network changes.
SOP-15|Firewall changes|Review a rule request and verify the change after deployment.
POL-16|Vulnerability management|Set priorities and deadlines for fixing reported flaws.
SOP-17|Patch management|Test updates, deploy in stages and plan for rollback.
SOP-18|Monitoring & logs|Choose events to track and check for gaps in logs.
POL-19|Incident response|Define severity levels, escalation paths and decision makers.
SOP-20|Malware response|Isolate devices and check when they can reconnect.
SOP-21|Ransomware response|Contain the incident, preserve evidence and restore from backup.
SOP-22|Digital evidence|Protect originals and record each transfer of evidence.
SOP-23|Backup & restoration|Schedule backups and test recovery of critical files.
POL-24|Disaster recovery|Set priorities and recovery targets for essential services.
POL-25|Business continuity|Plan how essential work will continue during an outage.
POL-26|Change management|Define when a change needs approval, testing and review.
POL-27|Secure development|Build security checks into design, development and release.
POL-28|Database security|Protect sensitive records and review administrator access.
POL-29|Encryption & keys|Assign responsibility for key storage, renewal and retirement.
POL-30|Removable media|Decide when staff can use USB drives and portable storage.
POL-31|Cloud security|Assign responsibility for cloud settings, accounts and recovery.
POL-32|Supplier security|Check vendor risks and agree on access and exit arrangements.
POL-33|Personal devices & BYOD|Set rules for work data on personal phones and laptops.
POL-34|Security awareness|Plan staff training and measure how people respond.
SOP-35|Media sanitisation|Check retention rules and record how data was removed.
POL-36|Office audit policy|Define audit scope, independence and reporting duties.
SOP-36|Office security audit|Sample evidence, report findings and retest the fixes.
SOP-37|Security assessments|Agree on written permission, scope and when to stop a test.
POL-38|Security exceptions|Record who accepts a risk and when approval expires.
POL-39|Physical security|Control access to premises and protect equipment.
SOP-40|Supplier audit|Check a supplier’s controls and follow up on findings.
SOP-41|Incident coordination|Record the first report and coordinate the response.
BIZ-01|Business security|Set baseline controls for customers, staff and operations.
BIZ-02|Small business security|Protect payments, customer accounts and backups with a small team.
BIZ-03|Medium business security|Coordinate security across departments and locations.
BIZ-04|Business data sharing|Decide what to share, with whom and for how long.
SOP-42|Office risk analysis|Assess threats to office systems and prioritise action.
SOP-43|Office disaster recovery|Restore priority services and check that work can resume.
HOM-01|Family security|Protect shared accounts, phones and household devices.
HOM-02|Smart home & IoT|Secure the router and manage connected devices.
HOM-03|Teen safety|Agree on privacy settings and when to ask for help.
HOM-04|Support for older users|Help a trusted person recognise scams and request support.
HOM-05|Family data sharing|Decide how to share photos, documents and personal details.
HOM-06|Social media safety|Manage account privacy and handle suspicious messages.
HOM-07|Home audit policy|Agree on what to review at home and how often.
HSP-01|Home risk analysis|Identify household risks and choose which to address first.
HSP-02|Home disaster recovery|Recover household accounts, devices and files after an incident.
HSP-03|Home security audit|Check devices, accounts and backups with your household.
REF-01|India’s cyber framework|Find the Indian cybersecurity and data protection rules to review.
REF-02|Cyber law for users|Understand reporting options and user rights in India.
REF-03|CERT-In audit guidance|Turn audit guidance into questions and requests for evidence.
REF-04|Windows forensic logs|Enable event logging and verify exported records.
REF-05|Linux forensic logs|Preserve journal and audit records for forensic review.
""".strip().splitlines())}

def rstlink(label,dest):
    return chr(96)+label+' <'+dest+'>'+chr(96)+'__'
def heading(t,mark='-'):
    return t+'\n'+mark*len(t)
def table(headers,rows,widths='26 55 19'):
    lines=['.. list-table::','   :widths: '+widths,'   :header-rows: 1','']
    for cells in [headers]+rows:
        lines+=['   * - '+cells[0]]+['     - '+cell for cell in cells[1:]]
    return '\n'.join(lines)
def write_readmes(docs,version):
    def view(k,label):
        return rstlink(label,SITE+'#'+k.lower())
    def word(k):
        return rstlink('Word ↓',SITE+docs[k]['word'])
    def save(directory,chunks):
        (ROOT/directory/'README.rst').write_bytes(('\n\n'.join(chunks).strip()+'\n').encode())
    cover='.. image:: assets/cover.png\n   :alt: InfoSecPolicies v'+version+' — Open the cybersecurity library of '+str(len(docs))+' editable policies, SOPs and guides.\n   :target: '+SITE
    def nav(items):
        return '   ·   '.join(items)
    counts={t:sum(1 for d in docs.values() if d['type']==t) for t in ('Policy','SOP','Guide')}
    # Local PNG labels work with GitHub's reStructuredText renderer. Keep their
    # counts and the cover in sync with the library when preparing a new edition.
    links=[
        ('policies','policies',str(counts['Policy'])+' policies'),
        ('sops','sops',str(counts['SOP'])+' SOPs'),
        ('guides','guides',str(counts['Guide'])+' guides'),
        ('sets','starter-sets','All seven starter sets'),
        ('home','set-home','Home and family — accounts, Wi-Fi and recovery'),
        ('small','set-small','Small business — payments, staff access and backups'),
        ('audit','set-audit','Security audits — scope, evidence and follow-up'),
        ('response','set-response','Incident response — triage, containment and recovery')]
    images=['.. |'+k+'| image:: assets/nav-'+k+'.png\n   :alt: '+alt+'\n   :target: '+SITE+'#'+anchor for k,anchor,alt in links]
    landing=[cover,
        '|policies| |sops| |guides| |sets|',
        rstlink('Search the library',SITE)+' by topic or document ID. Each policy, standard operating procedure (SOP) and guide has an online reader and an editable Word template.',
        heading('Choose a starter set','='),
        '|home| |small|\n|audit| |response|',
        nav([view('set-family','Teenagers & supported users'),view('set-medium','Multi-site businesses'),view('set-office','Office security')]),
        heading('Inside the library','='),
        '.. image:: assets/directory.png\n   :alt: 40 policies, 18 SOPs and 5 guides. Office policies 29, office SOPs 15, home policies 7, guides 5, business policies 4 and home SOPs 3.\n   :target: '+REPO+'/blob/main/registers/control-matrix.csv',
        'The '+rstlink('control matrix','registers/control-matrix.csv')+' lists each document, the checks it supports and the evidence to keep. The '+rstlink('starter set index','registers/starter-sets.csv')+' shows which documents belong together.',
        heading('Open a template','='),
        'Select a title to read it online. Choose **Word** to edit an individual copy.']
    for name,ids in [
        ('Home & family',['HSP-02','HSP-03']),
        ('Workplace',['POL-01','BIZ-02']),
        ('Audit & response',['SOP-36','SOP-21']),
        ('India & CERT-In',['REF-02','REF-03']),
        ('Forensic logs',['REF-04','REF-05'])]:
        line='**'+name+'**  —  '+nav([view(k,CARD[k][0])+' ('+word(k)+')' for k in ids])
        landing.append(line)
    folders=[]
    for audience,(slug,label) in GROUPS.items():
        ks=sorted(k for k,d in docs.items() if d['audience']==audience)
        folder=Path(docs[ks[0]]['word']).parent
        folders.append(rstlink(label,folder.as_posix()+'/'))
        page=[heading(label,'='),nav([view('toc-'+slug,'Browse online ↗'),rstlink('All collections',REPO+'#readme'),view('starter-sets','Starter sets')]),
           GROUP_INFO[slug]+'. Select a title to read it or choose **Word** for an editable copy.',
           table(['Read online','What you can do','Edit'],[[view(k,k+' · '+docs[k]['title']),CAPTIONS[k],word(k)]for k in ks],'35 51 14'),
           nav(['Version '+version,'© 2026 Cybersecurity Policies and SOPs contributors',view('reuse','CC BY 4.0')])]
        save(folder,page)
    landing +=[
        heading('Browse on GitHub','='),
        nav(folders),
        heading('Adapt and share','='),
        'For example, use the '+view('sop-23','backup and restoration SOP')+' to choose a test file, agree on a recovery time and record the result in the '+view('sop-23-forms','restoration forms')+'.',
        'Work in a private copy. Assign owners, set a review date and test the steps. Keep completed forms, credentials and incident evidence out of this public repository.',
        nav([view('adopt','Adoption guide'),view('sources','Official sources'),view('contribute','Contribute'),view('security','Sensitive reports')]),
        '**Version '+version+'**  ·  Documents and forms use '+rstlink('CC BY 4.0','LICENSES/CC-BY-4.0.txt')+'. '+view('credit-example','Credit the authors')+' and identify changes. Scripts use the '+rstlink('MIT licence','LICENSES/MIT.txt')+'.',
        '© 2026 Cybersecurity Policies and SOPs contributors   ·   '+rstlink('Licence scope','LICENSE.txt')+'   ·   '+rstlink('DM Sans','assets/DM-Sans-OFL.txt')]
    save(Path('.'),landing+images)

def generate():
    text, records, blocks = load()
    pieces = [text.split('<!-- BEGIN ',1)[0].rsplit('## Organisation policies · Full text',1)[0]]
    keys = list(blocks)
    for pos, key in enumerate(keys):
        spec = blocks[key]
        pieces.append(spec)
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
    edition=edition.group(1)
    if set(keys)!=set(CAPTIONS) or set(keys)!=set(CARD):
        raise ValueError('Update the summaries when adding or removing an ID.')
    write_readmes(records,edition)
    cards,articles,shortcuts=[],[],[]
    esc=html.escape
    order=FEATURED+[k for k in keys if k not in FEATURED]
    def icon(sym):
        return '<svg class="i" aria-hidden="true"><use href="#i-'+sym+'"/></svg>'
    def wrap(body):
        body=body.replace('<table>', '<div class="scroll" tabindex="0"><table>').replace('</table>', '</table></div>')
        return re.sub(r'<a href="(https?://)', r'<a target="_blank" rel="noopener noreferrer" href="\1',body)
    def pill(k):
        d=records[k]
        kind=d['type']
        return ('<span class="pill '+kind+'">'+icon(kind)+('Guide' if kind=='Guide' else kind)+'</span><span class="code">'+k+'</span>')
    def bookmark(k):
        return '<button class="mini fav" type="button" data-save="'+k.lower()+'" aria-label="Save '+k+'" title="Save '+k+'" aria-pressed="false">'+icon('save')+'</button>'
    def download(k,primary=False):
        d=records[k]
        return ('<a download class="'+('btn primary' if primary else 'word')+'" href="'+esc(d['word'])+'" aria-label="Download '+k+' as Word">'+icon("download")+('Download Word' if primary else 'Word')+'</a>')
    for k in order:
        d=records[k]
        title=esc(d['title'])
        summary=esc(CAPTIONS[k])
        slug,label=GROUPS[d['audience']]
        key=k.lower()
        kind=d['type']
        focus='homes' if slug.startswith('home') else 'office' if slug.startswith('org') else slug
        cards.append(f'''<article class="card" data-key="{key}" data-group="{slug}" data-focus="{focus}" data-kind="{kind}">
<div class="cardtop">{pill(k)}{bookmark(k)}</div>
<h3><a href="#{key}" title="{title}">{esc(CARD[k][0])}</a></h3>
<p>{esc(CARD[k][1])}</p>
<div class="actions"><a class="read" href="#{key}" aria-label="Read {title}">Read online {icon('arrow')}</a>{download(k)}</div></article>''')
    for pos,k in enumerate(keys):
        key=k.lower()
        d=records[k]
        slug,label=GROUPS[d['audience']]
        title=esc(d['title'])
        summary=esc(CAPTIONS[k])
        body=wrap(groups[pos+1])
        body=body.split('</h3>',1)[1].split('</p>',2)[2].strip()
        anchorlinks=[]
        def annotate(m):
            txt=m[1]
            i=len(anchorlinks)+1
            r=key+'-s'+str(i)
            if re.match(r'^1\. ',txt):r=key+'-start'
            if re.match(r'^Annexure ',txt) and not any(x[0]==key+'-forms' for x in anchorlinks):r=key+'-forms'
            anchorlinks.append((r,txt))
            return '<h2 id="'+r+'">'+txt+'</h2>'
        body=re.sub(r'<div id="'+key+r'-(?:start|forms)"></div>', '', body)
        body=re.sub(r'<h4>(.*?)</h4>', annotate,body,flags=re.S)
        body=body.replace('<h5>','<h3>').replace('</h5>','</h3>')
        if not all(any(x[0]==key+q for x in anchorlinks) for q in ('-start','-forms')):raise ValueError(k)
        # Put editable identity fields with their approval records. Keep immediate advice visible.
        identity,body=body.split('</p>',1)
        first='<h2 id="'+key+'-s1">Local ownership and approval</h2>'
        if first not in body:raise ValueError('Missing adoption heading '+k)
        pre,after=body.split(first,1)
        boundary=re.search(r'<h3>Related documents</h3>|<h2 id="',after)
        if not boundary:raise ValueError('Missing start '+k)
        body=(pre.strip()+'<details class="approval" id="'+key+'-s1"><summary>Local ownership and approval</summary>'
              +identity+'</p>'+after[:boundary.start()]+'</details>'+after[boundary.start():])
        sectionnav=''.join('<a href="#'+r+'">'+txt+'</a>'for r,txt in anchorlinks)
        prev=('<a href="#'+keys[pos-1].lower()+'">← '+keys[pos-1]+'</a>') if pos else ''
        nxt=('<a href="#'+keys[pos+1].lower()+'">'+keys[pos+1]+' →</a>') if pos+1<len(keys) else ''
        articles.append(f'''<section id="{key}" class="doc" data-key="{key}" aria-labelledby="{key}-title">
<div class="crumb"><a class="back" href="#catalogue">{icon('back')} Library</a><span>/</span><a href="#toc-{slug}">{label}</a></div>
<div class="articlehead">
<div class="cardtop">{pill(k)}<span class="code">Draft {edition}</span>{bookmark(k)}</div>
<h1 id="{key}-title">{title}</h1><p>{summary}</p>
<div class="buttons">{download(k,True)}<a class="btn" href="#{key}-forms">Forms &amp; annexures</a><button type="button" class="btn print">{icon('print')} Print</button><button class="btn share" type="button" data-url="{key}">{icon('copy')} Copy link</button></div>
</div>
<div class="reading"><details class="outline" open><summary>On this page</summary><nav>{sectionnav}</nav></details>
<div class="prose">{body}
<div class="after">{prev}<a href="#{key}">Back to top ↑</a>{nxt}</div></div></div></section>''')
    audience_specs=[
        ('home','Home and family','Check your router, accounts and backups. Agree on a plan to recover important files.'),
        ('family','Teenagers and supported users','Choose a trusted contact and practise how to respond to a suspected scam.'),
        ('small','Small business','Review supplier payments, staff access and how you would restore a lost file.'),
        ('medium','Multi-site business','Assign responsibilities and compare the controls in two locations.'),
        ('office','Office security programme','Connect services to owners, incident decisions and recovery targets.'),
        ('audit','Audit and assurance','Select criteria, collect evidence and retest the fixes.'),
        ('response','Incident response','Coordinate the first report, preserve evidence and prepare to recover.')]
    with (ROOT/'registers/starter-sets.csv').open(encoding='utf8',newline='') as f:
        sets={r['set']:r['ids'].split()for r in csv.DictReader(f)}
    for a,name,info in audience_specs:
        body=''.join('<li><a href="#'+k.lower()+'"><span class="code">'+k+'</span>'+esc(records[k]['title'])+'</a></li>' for k in sets[a])
        shortcuts.append(f'<details class="set" id="set-{a}"><summary><b>{name}</b><span>{info}</span></summary><ol>{body}</ol></details>')
    # One task per view. Preserve shared anchors without mixing admin notes into reader pages.
    admin=[]
    parts=re.split(r'<div id="((?!credit-example)[a-z0-9-]+)"></div>',wrap(groups[-1]))
    for name,section in zip(parts[1::2],parts[2::2]):
        section=section.strip()
        section=re.sub('<h3>(.*?)</h3>',r'<h1>\1</h1>',section,count=1)
        admin.append(f'<section class="resource" id="{name}"><div class="crumb"><a href="#overview">← Library</a></div><div class="prose">{section}</div></section>')
    admin='\n'.join(admin)
    def asset(fn):
        return base64.b64encode((ROOT/'assets'/fn).read_bytes()).decode()
    substitutions={'@@VERSION@@':edition,'@@MIT@@':(ROOT/'LICENSES/MIT.txt').read_text(encoding='utf-8').strip(),
    '@@DIGEST@@':hashlib.sha256(MASTER.read_bytes()).hexdigest(),'@@REPO@@':REPO,'@@SITE@@':SITE,
    '@@ART@@':asset('library.svg'),'@@REGULAR@@':asset('DMSans_400Regular.ttf'),'@@BOLD@@':asset('DMSans_700Bold.ttf'),
    '@@OFL@@':(ROOT/'assets/DM-Sans-OFL.txt').read_text(encoding='utf-8'),
    '@@CARDS@@':'\n'.join(cards),'@@ARTICLES@@':'\n'.join(articles),'@@SETS@@':'\n'.join(shortcuts),'@@ADMIN@@':admin,
    '@@GROUPS@@':''.join('<span class="route" id="toc-'+v[0]+'"></span>' for v in GROUPS.values())}
    result=TEMPLATE
    for k,v in substitutions.items(): result=result.replace(k,v)
    (ROOT/'index.html').write_bytes(result.encode('utf8'))
    print('Built the reader, repository homepage and six folder indexes.')

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="source-sha256" content="@@DIGEST@@">
<meta name="description" content="Read and adapt 63 cybersecurity policies, incident procedures and reference guides for households, businesses and security teams. Free Word downloads and Indian guidance.">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; font-src data:; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="theme-color" content="#060f1d">
<title>Cybersecurity library · InfoSecPolicies</title>
<link rel="canonical" href="@@SITE@@">
<meta property="og:type" content="website">
<meta property="og:site_name" content="InfoSecPolicies">
<meta property="og:title" content="Cybersecurity library · InfoSecPolicies">
<meta property="og:description" content="Explore 40 policies, 18 procedures and 5 practical guides. Read online or edit a Word template.">
<meta property="og:image" content="@@SITE@@assets/social.png">
<meta property="og:image:alt" content="Information Security Policies with the cyan owl emblem">
<meta property="og:url" content="@@SITE@@">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 40 40'%3E%3Crect width='40' height='40' rx='9' fill='%23061322'/%3E%3Cpath fill='%231eeaff' d='M2 4l18 10L38 4l-5 11 2 5-3 9-12 9L8 29l-3-9 2-5zm8 12 3 10 7 8 7-8 3-10-10 6Z' fill-rule='evenodd'/%3E%3C/svg%3E">
<!-- Document text and illustration © 2026 Cybersecurity Policies and SOPs contributors. CC BY 4.0.
@@MIT@@
DM Sans
@@OFL@@
-->
<style>@font-face{font-family:DM;src:url(data:font/ttf;base64,@@REGULAR@@) format("truetype");font-weight:400;font-display:swap}
@font-face{font-family:DM;src:url(data:font/ttf;base64,@@BOLD@@) format("truetype");font-weight:700;font-display:swap}
:root{--ink:#14273e;--soft:#53647a;--link:#00698b;--purple:#1287ba;--paper:#fff;--wash:#f3f7fb;--edge:#d8e2ec;--tint:#e5f5fb;--hover:#6cb9d3;--top:68px;--sop:#00694e;--mint:#ddf8ee;--honey:#fff1d7;--guide:#884800;--shade:#0d2d4c07;--policy:#394fc5;--periwinkle:#ecf0ff;--active:#0c2941;--onactive:#fff;--cyan:#38e5fb;color-scheme:light;scroll-padding-top:calc(var(--top) + 15px)}
:root[data-mode=dark]{--ink:#f0f6ff;--soft:#a8bbd1;--link:#46deff;--purple:#34dcff;--paper:#0e1c2d;--wash:#07111f;--edge:#21344a;--tint:#123449;--hover:#2f8aa7;--sop:#55ebc4;--mint:#0d3736;--honey:#3a2b1b;--guide:#ffc275;--shade:#030e1c29;--policy:#adbfff;--periwinkle:#1f2e51;--active:#57e4fa;--onactive:#042035;color-scheme:dark}
*{box-sizing:border-box}
body{font:16px/1.55 DM,"Segoe UI",Arial,sans-serif;color:var(--ink);background:var(--wash);margin:0;-webkit-font-smoothing:antialiased}
h1,h2,h3,p{margin:0}h1,h2,h3{line-height:1.14}a{color:var(--link);text-underline-offset:3px;text-decoration:none}a:hover{text-decoration:underline}
button,select,input{background:transparent;border:none;font:inherit;color:inherit;border-radius:0;margin:0;padding:0}button,select,summary{cursor:pointer}a,button,summary{-webkit-tap-highlight-color:transparent}
[hidden]{display:none!important}::selection{background:#96eeff;color:#151222}
:focus-visible{outline:3px solid var(--purple);outline-offset:3px}main:focus{outline:none}
.wrap{width:min(1570px,92vw);margin:auto}.symbols{position:absolute;width:0;height:0}
.i{width:19px;height:19px;stroke:currentColor;stroke-width:1.85;stroke-linecap:round;stroke-linejoin:round;fill:none;flex:none;vertical-align:middle}
.skip{position:fixed;left:12px;top:-130px;background:white;z-index:10;padding:10px}.skip:focus{top:12px}
.mast{position:sticky;top:0;z-index:6;background:var(--paper);border-bottom:1px solid var(--edge)}
.navbar,.brand,.navbar nav,.navbar nav a,.utils,.btn,.mini,.controls,.toggle,.filter,.search,.toolbar,.cardtop,.actions,.actions a,.pill,.buttons,.crumb,.crumb a,.after,.resultline{display:flex;align-items:center}
.navbar{height:var(--top);justify-content:space-between;gap:22px}
.brand{gap:10px;font-size:21px;letter-spacing:-.95px;font-weight:700;color:var(--ink);white-space:nowrap}.brand svg{width:33px}
.brand:hover,.btn:hover,.navbar a:hover,.card h3 a:hover,.actions a:hover{text-decoration:none}
.navbar nav{gap:32px;margin-left:auto}.navbar nav a{font-size:15px;gap:6px;color:var(--soft);font-weight:700}
.navbar nav a[aria-current],.navbar nav a:hover,.mini:hover,.actions a:hover,.card h3 a:hover{color:var(--link)}
.navbar nav a .i{width:16px}#count:empty{display:none}#count{padding:2px 6px;font-size:12px;background:var(--tint);border-radius:6px}
.utils{gap:17px;border-left:1px solid var(--edge);padding-left:17px}
.mini{width:35px;height:35px;justify-content:center;border-radius:8px;color:var(--soft)}
.mini:hover{background:var(--tint)}
.btn{font-size:14px;font-weight:700;line-height:1.3;gap:8px;border-radius:10px;border:1px solid var(--edge);justify-content:center;padding:12px 17px;background:var(--paper);color:var(--ink);box-shadow:0 2px 3px var(--shade)}
.btn .i{width:17px;height:17px}.btn:hover{border-color:var(--hover);background:var(--tint);color:var(--link)}
.primary{background:var(--active);color:var(--onactive);border-color:transparent}
.primary:hover{background:var(--link);color:var(--paper)}
.mast{background:#060f1d;border-color:#173149;color:#eef6ff;--link:var(--cyan);--soft:#b6c9e0;--edge:#23384c;--tint:#142f46}
.brand{color:inherit;font-size:23px;letter-spacing:-1px}.brand b{color:var(--cyan)}.brand svg{width:37px}
.navbar nav,.navbar nav a{height:100%}.navbar nav a[aria-current]{box-shadow:inset 0 -2px var(--cyan)}
.navbar nav a{font-size:14px}.navbar nav{gap:34px}
.intro{overflow:hidden;background:linear-gradient(102deg,#071528 2%,#071b33 44%,#05213d 76%,#061b32);border-bottom:1px solid var(--edge);position:relative}
.intro:before{content:"";position:absolute;inset:0;background:linear-gradient(90deg,#071528 2%,transparent 76%),linear-gradient(#37b9ff10 1px,transparent 1px) center/42px 42px,linear-gradient(90deg,#37b9ff10 1px,transparent 1px) center/42px 42px;pointer-events:none}
.hero{display:flex;align-items:center;position:relative;min-height:clamp(264px,19.5vw,317px)}
.copy{padding:42px 0;width:60%;position:relative;z-index:1}
.hero h1{font-size:clamp(42px,4.25vw,70px);font-weight:700;color:#f5f9ff;letter-spacing:-.062em;line-height:1.04}
.hero em{font-style:normal;color:var(--cyan)}
.hero p{margin:12px 0 25px;font-size:clamp(16px,1.24vw,19px);color:#b5c9df;letter-spacing:-.012em}
.art{mask-image:linear-gradient(transparent,#000 6%,#000 94%,transparent);width:62%;height:100%;position:absolute;right:-7%;object-fit:contain;pointer-events:none}
.search{background:#0c223b;width:min(83%,615px);border:1px solid #375874;border-radius:12px;padding:0 14px 0 18px;height:54px;gap:13px;color:#b4c8dc;box-shadow:0 5px 15px #0002}
.search:focus-within{border-color:var(--cyan);box-shadow:0 0 0 3px #20efff2b}
.search .i{width:21px;height:21px;color:var(--cyan)}
.search input{width:100%;min-width:0;color:#f5faff;outline:none;color-scheme:dark}
.search input::placeholder{color:#b0c6dd;opacity:1}
kbd{border:1px solid #385672;background:#142d45;border-radius:6px;padding:1px 8px;font:14px/22px monospace}
#pages{max-width:1180px}
.route{display:block;height:0}
#catalogue{padding:24px 0 20px;min-height:56vh}
.toolbar{flex-wrap:wrap;gap:16px;justify-content:space-between;margin-bottom:19px}
#tabs{display:flex;align-items:center;gap:6px}#tabs button{color:var(--soft);font-size:15px;font-weight:700;display:flex;gap:8px;align-items:center;border-radius:10px;height:41px;padding:0 14px}
#tabs span{font-size:12px;font-variant-numeric:tabular-nums;line-height:20px;border-radius:6px;background:var(--edge);padding:0 6px}
#tabs button:hover{background:var(--tint);color:var(--link)}
.controls{gap:14px}.toggle,.filter{border:1px solid var(--edge);border-radius:10px;padding:3px;background:var(--paper);height:42px}
.toggle button{border-radius:7px;color:var(--soft);height:34px;width:37px}.toggle [aria-pressed=true]{background:var(--tint);color:var(--link)}
.toggle .i{height:18px;width:18px}
.filter{font-size:14px;padding:0 11px;position:relative}.filter .i{position:absolute;left:13px;width:17px;pointer-events:none}
select{font-weight:700;font-size:14px;height:38px;padding:0 1px 0 26px;max-width:195px}option{background:var(--paper);color:var(--ink)}
.resultline{justify-content:space-between;gap:15px;color:var(--soft);font-size:15px;margin:0 1px 16px}#clear{color:var(--link);font-weight:700}
#cards{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:clamp(12px,1.05vw,19px)}
.card{display:flex;flex-direction:column;padding:13px clamp(14px,1.18vw,21px) 10px;border-radius:14px;min-width:0;border:1px solid var(--edge);background:var(--paper);box-shadow:0 3px 7px var(--shade);transition:border-color .16s,transform .16s,box-shadow .16s}
.card:hover,.card:focus-within{border-color:var(--hover);transform:translateY(-2px);box-shadow:0 8px 24px #00142817}
.cardtop{gap:10px}.pill{gap:5px;font-size:12px;letter-spacing:.005em;border-radius:7px;padding:4px 8px;line-height:18px;font-weight:700;background:var(--pill)}
.Policy{--pill:var(--periwinkle);color:var(--policy)}.SOP{--pill:var(--mint);color:var(--sop)}.Guide{--pill:var(--honey);color:var(--guide)}
.pill .i{width:15px;height:15px;stroke-width:2}
.code{font:12px/1.2 "SFMono-Regular",Consolas,monospace;letter-spacing:.025em;color:var(--soft)}
.fav{margin-left:auto;margin-right:-6px}.fav .i{width:20px;height:20px;stroke-width:1.7}.fav[aria-pressed=true] .i{fill:var(--purple);color:var(--purple)}
.card h3{font-size:clamp(17px,1.3vw,21px);letter-spacing:-.034em;line-height:1.2;margin:12px 0 7px}
.card h3 a{color:var(--ink)}
.card p{font-size:clamp(14px,.97vw,15px);line-height:1.46;color:var(--soft);margin-bottom:18px}
.actions{justify-content:space-between;gap:10px;margin-top:auto;border-top:1px solid var(--edge);padding-top:8px}
.actions a{font-size:clamp(13px,.93vw,14px);font-weight:700;gap:5px}.actions .i{width:17px;height:17px}.word{color:var(--soft)}.actions .word:hover,.actions .read:hover{text-decoration:underline}
#cards.list{grid-template-columns:1fr;gap:12px}.list .card{display:grid;gap:3px 20px;grid-template-columns:186px minmax(0,1fr) 211px;align-items:center}
.list .cardtop{grid-row:1/3;flex-wrap:wrap}.list .card h3,.list .card p{margin:0}.list .card h3{font-size:19px}.list .card p{grid-column:2}
.list .actions{grid-column:3;grid-row:1/3;border:0;margin:auto 0;padding:0}
.empty,.more{margin:30px auto;text-align:center}.more .btn{margin:auto;min-width:216px}.empty p,#saved p,.resource>p{margin:12px 0 24px;color:var(--soft)}
#saved h1,.resource h1{font-size:clamp(35px,4vw,52px);letter-spacing:-.05em}
footer{border-top:1px solid var(--edge);background:var(--paper);color:var(--soft);font-size:14px}
footer b{color:var(--ink)}footer .wrap{padding:32px 0;display:flex;align-items:center;justify-content:space-between;gap:22px;flex-wrap:wrap}
footer nav{display:flex;flex-wrap:wrap;gap:10px 20px}footer a{font-weight:700;color:var(--soft)}
#toast{position:fixed;z-index:12;bottom:22px;left:50%;transform:translateX(-50%);color:var(--paper);background:var(--ink);padding:12px 22px;border-radius:12px;font-size:15px;min-width:max-content}
.js #pages>section:not(.active){display:none}
.doc,.resource{padding:27px 0 80px}
.crumb{font-size:14px;gap:9px;font-weight:700;color:var(--soft);margin-bottom:25px}
.crumb a{gap:6px}.crumb .i{width:16px}
.articlehead{max-width:990px}.articlehead h1{margin:15px 0;font-size:clamp(35px,4.2vw,54px);letter-spacing:-.052em;max-width:960px;text-wrap:balance}
.articlehead>p{font-size:19px;color:var(--soft);max-width:790px;line-height:1.48}
.articlehead .fav{margin:0 0 0 4px}
.buttons{flex-wrap:wrap;gap:10px;margin:22px 0 30px}
.reading{display:grid;grid-template-columns:265px minmax(0,1fr);gap:35px;align-items:start}
.outline{position:sticky;top:calc(var(--top) + 22px);max-height:calc(100vh - var(--top) - 40px);overflow:auto;scrollbar-width:thin;font-size:14px}
.outline summary{font-size:16px;font-weight:700;margin-bottom:9px}
.outline a{display:block;color:var(--soft);line-height:1.38;padding:7px 13px;border-left:2px solid var(--edge)}
.outline a:hover,.outline a[aria-current]{background:var(--tint);border-color:var(--link);color:var(--link);text-decoration:none}
.prose{min-width:0;line-height:1.7;overflow-wrap:anywhere;padding:clamp(20px,3vw,40px);background:var(--paper);border-radius:18px;border:1px solid var(--edge)}
.prose>:first-child{margin-top:0}.prose p,.prose blockquote{margin:1em 0}.prose a{text-decoration:underline}.prose a:hover{text-decoration-thickness:2px}
.prose h2,.prose h3,.prose h4,.prose h5{margin:1.7em 0 .65em;letter-spacing:-.032em;line-height:1.25;text-wrap:balance}
.prose h2{border-top:1px solid var(--edge);padding-top:1em;font-size:26px}.prose h3{font-size:21px}
.prose h4,.prose h5{font-size:18px}.prose ol,.prose ul{padding-left:1.6em}.prose li{margin:.5em 0}
.prose blockquote{border-left:3px solid var(--purple);padding:1px 18px;background:var(--tint)}
.scroll{overflow:auto;margin:15px 0 20px;max-width:100%;border:1px solid var(--edge);border-radius:11px}
table{width:100%;border-collapse:collapse;font-size:14.5px;line-height:1.53}td,th{min-width:8rem;padding:12px 14px;border-bottom:1px solid var(--edge);vertical-align:top;text-align:left}th{background:var(--tint)}td:first-child{font-weight:700}tbody tr:last-child td{border-bottom:0}
pre{padding:16px;border-radius:10px;background:#17182b;color:#eeeefe;overflow:auto;font-size:14px}
hr{border:0;border-top:1px solid var(--edge)}
.after{margin-top:40px;justify-content:space-between;gap:12px}.resource{max-width:900px;margin:auto}
.set{padding:19px 22px;border:1px solid var(--edge);background:var(--paper);margin:10px 0;border-radius:13px}
.set summary{position:relative;list-style:none;padding-right:32px}.set summary::-webkit-details-marker{display:none}.set summary:after{content:"+";position:absolute;right:0;top:2px;color:var(--link);font-size:24px}.set[open] summary:after{content:"−"}
.set b{font-size:19px;letter-spacing:-.025em}.set span{display:block;color:var(--soft)}.set li{padding:6px 0}.set li span{display:inline-block;min-width:68px}
@media(max-width:1020px){
 .navbar nav{gap:18px}.utils{gap:9px;padding-left:10px}.navbar{gap:15px}.brand{font-size:19px}.brand svg{width:29px}
 
 .reading{grid-template-columns:205px minmax(0,1fr);gap:20px}
 #tabs button{padding:0 10px}.list .card{grid-template-columns:minmax(0,1fr) 185px}.list .cardtop{grid-row:1;grid-column:1/-1}.list .card p{grid-column:1}.list .actions{grid-column:2;grid-row:2/4}
}
@media(max-width:850px){
 .reading{display:block}.outline{position:static;background:var(--paper);border-radius:12px;padding:15px 18px;max-height:295px;border:1px solid var(--edge);margin-bottom:15px}.outline summary{margin:0}.outline nav{margin-top:10px}
}
.card h3{overflow-wrap:anywhere;text-wrap:pretty}
.card h3 a:hover{text-decoration:underline}
.actions a{min-height:32px}
.actions a.read{color:var(--link)}.actions a.word{gap:5px}
.word .i{width:15px}
#tabs button[aria-pressed=true]{color:var(--onactive);background:var(--active)}
#tabs button[aria-pressed=true] span{background:color-mix(in srgb,var(--onactive) 12%,transparent)}
.cardtop{gap:8px}
.navbar :focus-visible,.intro :focus-visible{outline-color:var(--cyan)}
.resource h1,.articlehead h1,.prose,.set{overflow-wrap:anywhere}
.prose h1{font-size:clamp(29px,3vw,41px)}
a:hover{text-underline-offset:4px}
html:not(.js) :is(.toggle,.toolbar,.search,.more,.mini,.print,.share,#nav-saved){display:none}
html:not(.js) #pages .doc:not(:target):not(:has(:target)),html:not(.js) #pages .resource:not(:target):not(:has(:target)){display:none}
@media(max-width:1199px){
 #cards{grid-template-columns:repeat(4,minmax(0,1fr))}
 .copy{padding:34px 0}.hero{min-height:240px}.art{width:62%;right:-8%}
}
@media(max-width:979px){
 #cards{grid-template-columns:repeat(3,minmax(0,1fr))}.search{width:92%}.hero p{max-width:305px}
}
@media(max-width:820px){
 #tabs button{padding:0 7px;gap:5px;font-size:14px}
 .toolbar{gap:10px;margin-bottom:16px}.controls{gap:8px}.filter{padding-inline:8px}.hero h1{font-size:4.9vw}
}
@media(max-width:744px){
 #cards{grid-template-columns:repeat(2,minmax(0,1fr))}
 .toolbar{gap:12px}.controls{width:100%;justify-content:space-between}
 #tabs{width:100%;justify-content:space-between}#tabs button{padding:0 10px}
 .copy{padding:26px 0}.hero{min-height:0}.navbar nav{gap:16px}.navbar,.utils{gap:10px}.utils{padding-left:8px}
 .hero p{margin:9px 0 18px;max-width:270px;font-size:15px}
 .search{height:49px;width:100%;font-size:16px;gap:9px;padding-left:13px}.search kbd{display:none}
 .list .card{display:flex;flex-direction:column;align-items:stretch;padding:10px 14px}.list .card p{display:none}.list .card h3{margin:4px 0 8px;font-size:17px}.list .actions{margin:0;padding:0}.list .actions a{font-size:13px}
}
@media(max-width:608px){
 :root{--top:94px}
 .navbar{display:grid;grid-template-columns:1fr auto;grid-template-rows:52px 42px;gap:0}
 .navbar nav{grid-column:1/-1;grid-row:2;justify-content:space-between;gap:10px;margin:0;padding:0 3px}
 .navbar nav a{font-size:14px}.brand{font-size:20px;gap:7px}.brand svg{width:31px}
 .utils{padding:0;border:0}
 .wrap{width:91%}.copy{width:100%;padding:22px 0}
 .hero h1{font-size:clamp(31px,8.4vw,40px);max-width:63%}
 .hero p{font-size:14px;line-height:1.45;max-width:62%;margin:10px 0 17px}
 .art{height:auto;width:100%;top:6%;right:-33%}
 #catalogue{padding-top:17px}#tabs{gap:1px}#tabs button{padding:0 6px;gap:4px;font-size:13px;height:37px}#tabs span{font-size:11px;padding:0 4px}
 .articlehead>p{font-size:17px}.articlehead h1,.resource h1{font-size:31px}.buttons{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:19px 0 14px}.buttons .btn{font-size:13px;padding:10px 6px;gap:5px;min-height:44px}
 .prose{padding:18px 15px}.prose h2{font-size:22px}td,th{padding:9px;min-width:7.1rem}.crumb{margin-bottom:17px}
 .doc,.resource{padding:18px 0 36px}footer{font-size:13px}.set{padding:15px}
 #toast{font-size:13px;max-width:96%;min-width:0;width:max-content}.filter select{max-width:181px}
}
@media(max-width:499px){
 #cards{grid-template-columns:1fr;gap:13px}.card{padding:12px 17px 10px}.card h3{margin:8px 0 6px;font-size:19px}.card p{margin-bottom:13px}
 .actions a{min-height:36px;font-size:14px}#tabs button{padding:0 4px}
}
@media(max-width:365px){#tabs span{display:none}.buttons .btn{font-size:12px}.hero p{max-width:66%}.art{right:-35%}.navbar nav a{font-size:13px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
@media print{.mast,.crumb,.buttons,.fav,.outline,footer,.toolbar,.more,.search,.art,.actions,.after,.resultline,#toast{display:none!important}
 :root,:root[data-mode=dark]{--ink:#111;--paper:white;--wash:white;--edge:#ddd;--soft:#333;--violet:#332572;--tint:#eeebff}
 .reading,.wrap,#cards{display:block;width:100%}.prose,.doc,.resource{padding:0;border:0}.card{break-inside:avoid;margin-bottom:10px}
 body,.articlehead>p{font-size:10pt}.articlehead h1{font-size:23pt;margin-bottom:8pt}.prose h2{font-size:15pt}.prose h3{font-size:12pt}.scroll{overflow:visible}table{font-size:8.4pt;table-layout:fixed}th,td{min-width:0;padding:6px}tr{break-inside:avoid}h1,h2,h3,h4{break-after:avoid}
 pre{white-space:pre-wrap;font-size:8pt;color:#111;background:white}.doc:after{content:"© 2026 Cybersecurity Policies and SOPs contributors · CC BY 4.0 · https://creativecommons.org/licenses/by/4.0/";font-size:8pt}}

.approval{border:1px solid var(--edge);background:var(--wash);border-radius:10px;padding:14px 16px;margin:26px 0}
.approval summary{font-weight:700;color:var(--link)}
.approval table{background:var(--paper)}
@media print{.intro,.hero h1,.hero p,.hero em{background:white;color:black}.intro:before{display:none}}
</style>
<script>document.documentElement.classList.add("js");try{document.documentElement.dataset.mode=localStorage.getItem("csl-mode")||"dark"}catch(e){document.documentElement.dataset.mode="dark"}</script>
</head>
<body>
<svg class="symbols" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<symbol id="i-Policy" viewBox="0 0 24 24"><path d="M12 2 3.7 5.5V11c0 5 3.4 8.7 8.3 11 4.9-2.3 8.3-6 8.3-11V5.5z"/><path d="m8.5 11.5 2.3 2.3 4.7-5"/></symbol>
<symbol id="i-SOP" viewBox="0 0 24 24"><rect x="5" y="4" width="14" height="17" rx="2"/><rect x="9" y="2" width="6" height="4" rx="1" fill="var(--pill)"/><path d="m8 12 2 2 5-5m-7 8h7"/></symbol>
<symbol id="i-Guide" viewBox="0 0 24 24"><path d="M12 6C9 4 6 4 2 4v15c4 0 7 0 10 2 3-2 6-2 10-2V4c-4 0-7 0-10 2v15"/></symbol>
<symbol id="i-save" viewBox="0 0 24 24"><path d="M6 4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v17l-6-4-6 4Z"/></symbol>
<symbol id="i-download" viewBox="0 0 24 24"><path d="M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5"/></symbol>
<symbol id="i-arrow" viewBox="0 0 24 24"><path d="M4 12h16m-7-7 7 7-7 7"/></symbol>
<symbol id="i-back" viewBox="0 0 24 24"><path d="M20 12H4m7-7-7 7 7 7"/></symbol>
<symbol id="i-up" viewBox="0 0 24 24"><path d="M5 19 19 5H6m13 0v13"/></symbol>
<symbol id="i-print" viewBox="0 0 24 24"><path d="M6 8V3h12v5M6 17H3V8h18v9h-3M6 14h12v7H6Z"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 5V3H3v13h2"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="10.6" cy="10.6" r="7.5"/><path d="m16 16 5 5"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><path d="M8 5h13M8 12h13M8 19h13M3 5h.5M3 12h.5M3 19h.5"/></symbol>
<symbol id="i-grid" viewBox="0 0 24 24"><path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"/></symbol>
<symbol id="i-moon" viewBox="0 0 24 24"><path d="M21 14.7A9.7 9.7 0 0 1 9.3 3 9.2 9.2 0 1 0 21 14.7Z"/></symbol>
<symbol id="i-sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 1v2m0 18v2M1 12h2m18 0h2M4 4l1 1m14 14 1 1M4 20l1-1M19 5l1-1"/></symbol>
<symbol id="i-filter" viewBox="0 0 24 24"><path d="M3 7h5m4 0h9M3 17h10m4 0h4"/><circle cx="10" cy="7" r="2"/><circle cx="15" cy="17" r="2"/></symbol>
</svg>
<a class="skip" href="#main">Skip to content</a>
<header class="mast"><div class="wrap navbar">
<a class="brand" href="#overview" aria-label="InfoSecPolicies home"><svg width="36" height="36" viewBox="0 0 40 40" aria-hidden="true"><path fill="#1eeaff" d="M1 4l19 10L39 4l-6 11 2 5-3 9-12 9L8 29l-3-9 2-5zm9 12 3 10 7 8 7-8 3-10-10 6Z" fill-rule="evenodd"/><path d="m11 19 7 4-5 1zm18 0-7 4 5 1z" fill="white"/><path fill="#259aff" d="m8 3 12 6 12-6-12 10zm10 22h4l-2 5z"/></svg><span>InfoSec<b>Policies</b></span></a>
<nav aria-label="Main"><a href="#overview" id="nav-home">Library</a><a href="#starter-sets" id="nav-sets">Starter sets</a><a href="#saved" id="nav-saved"><svg class="i" aria-hidden="true"><use href="#i-save"/></svg>Saved<span id="count"></span></a></nav>
<div class="utils"><button class="mini" id="theme" title="Switch theme" aria-label="Switch theme"><svg class="i" aria-hidden="true"><use href="#i-moon"/></svg></button></div>
</div></header>
<main id="main" tabindex="-1">
<div id="overview">
<div class="intro"><div class="wrap hero"><div class="copy">
<h1>Cybersecurity <em>library</em></h1>
<p>Editable policies, SOPs and guides for home and work.</p>
<div class="search"><svg class="i" aria-hidden="true"><use href="#i-search"/></svg><input id="query" type="search" aria-label="Search by topic, title or ID" aria-keyshortcuts="/" placeholder="Search by topic, title or ID" autocomplete="off" spellcheck="false"><kbd aria-hidden="true">/</kbd></div>
</div>
<img class="art" src="data:image/svg+xml;base64,@@ART@@" width="920" height="340" alt="">
</div></div>
<div id="catalogue" class="wrap">
@@GROUPS@@<span class="route" id="policies"></span><span class="route" id="sops"></span><span class="route" id="guides"></span>
<div id="saved" hidden><h1>Saved documents</h1><p>Bookmarks are stored in this browser.</p></div>
<div class="toolbar">
<div id="tabs" aria-label="Document type" role="group">
<button data-kind="" aria-pressed="true">All<span>63</span></button>
<button data-kind="Policy" aria-pressed="false">Policies<span>40</span></button>
<button data-kind="SOP" aria-pressed="false">SOPs<span>18</span></button>
<button data-kind="Guide" aria-pressed="false">Guides<span>5</span></button>
</div>
<div class="controls">
<label class="filter"><svg class="i"><use href="#i-filter"/></svg><select aria-label="Choose audience" id="audience"><option value="">All audiences</option><option value="homes">Home &amp; family</option><option value="business">Business</option><option value="office">Organisations</option><option value="guides">Reference guides</option></select></label>
<div class="toggle" role="group" aria-label="Display"><button id="grid" aria-label="Grid view" aria-pressed="true" title="Grid view"><svg class="i"><use href="#i-grid"/></svg></button><button id="list" aria-label="List view" aria-pressed="false" title="List view"><svg class="i"><use href="#i-list"/></svg></button></div>
</div></div>
<div class="resultline" hidden><b id="stats" role="status"></b><button id="clear">Reset filters</button></div>
<noscript>Choose a title below to open its full text. Enable JavaScript to use search and filters.</noscript>
<div id="cards">@@CARDS@@</div>
<div class="empty" hidden><h2 id="emptytitle">No matches</h2><p id="emptyhint"></p><a href="#overview">Browse all documents →</a></div>
<div class="more"><button class="btn" id="more">Show more</button></div>
</div></div>
<div class="wrap" id="pages">
<section id="starter-sets" class="resource"><div class="crumb"><a href="#overview">← Library</a></div>
<h1>Starter sets</h1><p>Choose a task and work through the documents in order.</p>@@SETS@@</section>
@@ARTICLES@@
@@ADMIN@@
</div>
</main>
<footer><div class="wrap"><div><b>InfoSecPolicies</b> · Version @@VERSION@@<br>© 2026 Cybersecurity Policies and SOPs contributors</div>
<nav><a href="#sources">Sources</a><a href="#reuse">CC BY 4.0</a><a href="#adopt">Using templates</a><a href="@@REPO@@" target="_blank" rel="noopener">GitHub ↗</a></nav>
</div></footer>
<div id="toast" hidden role="status"></div>
<script>"use strict";
const $=id=>document.getElementById(id), all=sel=>Array.from(document.querySelectorAll(sel));
const root=document.documentElement, query=$("query"), audience=$("audience");
const persist=(k,value)=>{try{localStorage.setItem('csl-'+k,value);return true}catch{return false}};
function preference(k,fallback){try{return localStorage.getItem('csl-'+k)||fallback}catch{return fallback}}
const narrow=matchMedia("(max-width:850px)");
function mode(dark){
 root.dataset.mode=dark?'dark':'light';
 $('theme').firstElementChild.firstElementChild.setAttribute('href',dark?'#i-sun':'#i-moon');
 $('theme').setAttribute('aria-label',dark?'Use light theme':'Use dark theme')
}
mode(root.dataset.mode==='dark');
$('theme').onclick=()=>{mode(root.dataset.mode!=='dark');persist('mode',root.dataset.mode)};
function layout(list){
 $('cards').classList.toggle('list',list);
 $('grid').setAttribute('aria-pressed',String(!list)); $('list').setAttribute('aria-pressed',String(list))
}
layout(preference('view','grid')==='list');
for(const v of ['list','grid'])$(v).onclick=()=>{layout(v==='list');persist('view',v)};
const clean=t=>t.toLowerCase().replace(/[‐‑–—]/g,'-').replace(/\s+/g,' ').trim();
const data=all('.card').map((card,order)=>{
 const {key,kind,focus,group}=card.dataset;
 const doc=$(key);
 return {card,key,kind,group,focus,doc,order,title:clean(card.querySelector('h3').textContent+' '+doc.querySelector('h1').textContent),caption:clean(card.querySelector('p').textContent+' '+doc.querySelector('.articlehead p').textContent),body:clean(doc.querySelector('.prose').textContent)}
});
const index=new Map(data.map(d=>[d.key,d]));
let bookmarks;
try{bookmarks=new Set(JSON.parse(preference('saved','[]')).filter(x=>index.has(x)))}catch{bookmarks=new Set()}
let timer;
function note(text){
 clearTimeout(timer);$('toast').textContent=text;$('toast').hidden=false;
 timer=setTimeout(()=>$('toast').hidden=true,2450)
}
function updateSaves(){
 for(const b of all('[data-save]')){
  const key=b.dataset.save, saved=bookmarks.has(key);
  b.setAttribute('aria-pressed',String(saved));
  b.title=(saved?'Remove bookmark for ':'Save ')+key.toUpperCase();
  b.setAttribute('aria-label',b.title)
 }
 $('count').textContent=bookmarks.size||''
}
let kind='',savedOnly=false,limit=10,activeDoc=null,navObserver;
const kindBtns=all('#tabs button'),home=$('overview');
function filter(){
 const q=clean(query.value), terms=q.split(' ').filter(Boolean);
 const exact=index.has(q)?q:q.replace(/^([a-z]+)[ -]?(\d+)$/,'$1-$2');
 const matches=[];
 for(const item of data){
   const {card,key,title,caption,body,group,focus}=item;
   card.hidden=true;
   if(savedOnly&&!bookmarks.has(key)||kind&&kind!==item.kind||audience.value&&audience.value!==focus)continue;
   let rank=0;
   if(q){
     if(index.has(exact)){if(key!==exact)continue}
     else if(title.includes(q)||key.includes(q))rank=1;
     else if(caption.includes(q))rank=2;
     else if(terms.every(s=>title.includes(s)||caption.includes(s)||key.includes(s)))rank=3;
     else if(body.includes(q))rank=4;
     else if(terms.every(s=>body.includes(s)||title.includes(s)||caption.includes(s)))rank=5;
     else continue
   }
   matches.push({item,rank})
 }
 matches.sort((a,b)=>a.rank-b.rank||a.item.order-b.item.order);
 matches.slice(0,limit).forEach(({item})=>{$('cards').append(item.card);item.card.hidden=false});
 for(const b of kindBtns)b.setAttribute('aria-pressed',String(b.dataset.kind===kind));
 const n=matches.length,filtering=!!(kind||q||audience.value);
 document.querySelector('.resultline').hidden=!(filtering||savedOnly);
 $('clear').hidden=!filtering;
 $('stats').textContent=n+(n===1?' document':' documents')+(q?' matching “'+query.value.slice(0,68)+'”':'');
 const none=savedOnly&&bookmarks.size===0;
 document.querySelector('.empty').hidden=n>0;
 $('emptytitle').textContent=none?'No saved documents yet':'No matching documents';
 $('emptyhint').textContent=none?'Use the bookmark on a document to keep it here.':'Try another phrase or reset the filters.';
 $('more').parentNode.hidden=n<=limit;
 $('more').textContent='Show '+Math.max(0,Math.min(5,n-limit))+' more ('+Math.min(limit,n)+' of '+n+')';
 return matches
}
function reset(){kind='';query.value='';audience.value='';limit=10}
function clearRoute(){
 if($(location.hash.slice(1))?.classList.contains('route')||location.hash==='#catalogue'){
   try{history.replaceState(null,'','#overview')}catch{}
 }
}
function typed(){clearRoute();limit=10;filter()}
query.addEventListener('input',typed);
query.addEventListener('keydown',e=>{if(e.key==='Enter'){
 const matches=filter();if(matches.length===1){rememberList();location.hash=matches[0].item.key}
 else $('catalogue').scrollIntoView()
}});
for(const btn of kindBtns)btn.onclick=()=>{kind=btn.dataset.kind;if((audience.value==='guides'&&kind!=='Guide')||(kind==='Guide'&&audience.value!=='guides')||(kind==='SOP'&&audience.value==='business'))audience.value='';typed()};
audience.onchange=()=>{if(audience.value==='guides')kind='Guide';else if((kind==='Guide'&&audience.value)||(kind==='SOP'&&audience.value==='business'))kind='';typed()};
$('clear').onclick=()=>{reset();typed()};
$('more').onclick=()=>{const current=limit;limit+=5;const found=filter();found[current]?.item.card.querySelector('h3 a').focus({preventScroll:true})};
for(const b of all('[data-save]')) b.onclick=()=>{
 const k=b.dataset.save;
 if(bookmarks.has(k))bookmarks.delete(k);else bookmarks.add(k);
 const ok=persist('saved',JSON.stringify([...bookmarks]));
 updateSaves();if(savedOnly)filter();
 note(!ok?'Saved for this session only':bookmarks.has(k)?'Document saved':'Bookmark removed')
};
updateSaves();
function highlight(doc){
 if(navObserver)navObserver.disconnect();
 if(!doc||!('IntersectionObserver'in window))return;
 navObserver=new IntersectionObserver(entries=>{
   for(const entry of entries)if(entry.isIntersecting){
    const link=doc.querySelector('.outline a[href="#'+entry.target.id+'"]');
    if(!link)continue;
    doc.querySelector('.outline [aria-current]')?.removeAttribute('aria-current');
    link.setAttribute('aria-current','location');
    if(!narrow.matches){
     const box=doc.querySelector('.outline');
     if(link.offsetTop<box.scrollTop||link.offsetTop>box.scrollTop+box.clientHeight-45)box.scrollTop=Math.max(0,link.offsetTop-70)
    }
   }
 },{rootMargin:'-14% 0% -62% 0%'});
 doc.querySelectorAll('.prose h2').forEach(h=>navObserver.observe(h))
}
// Store only an opaque key in browser history. Keep search terms in memory
// for this page's lifetime so they do not appear in URLs or persistent storage.
const previousLists=new Map();
let listID=0;
function rememberList(){
 if(activeDoc||home.hidden)return;
 const key=history.state?.listID||String(++listID)+'-'+Date.now();
 try{history.replaceState({listID:key},'')}catch{return}
 previousLists.set(key,{kind,savedOnly,limit,phrase:query.value,audience:audience.value,y:window.scrollY});
 if(previousLists.size>40)previousLists.delete(previousLists.keys().next().value)
}
function restoreList(entry){
 kind=entry.kind;savedOnly=entry.savedOnly;limit=entry.limit;
 query.value=entry.phrase;audience.value=entry.audience
}
function route(fromHistory=false){
 const id=location.hash==='#appendices'?'adopt':location.hash.slice(1)||'overview';
 const node=$(id)||$('overview');
 const doc=node.closest('#pages>section');
 const anchor=node.closest('.route');
 const entry=fromHistory&&!doc?previousLists.get(history.state?.listID):null;
 const restore=!doc&&id==='catalogue'&&activeDoc;
 const old=activeDoc;
 activeDoc=doc;
 if(old&&old!==doc)old.classList.remove('active');
 home.hidden=!!doc;
 $('pages').hidden=!doc;
 if(doc){
   doc.classList.add('active');
   if(old!==doc){
    const t=doc.querySelector('.outline');if(t)t.open=!narrow.matches;
    highlight(doc)
   }
   if(narrow.matches&&id!==doc.id&&doc.querySelector('.outline'))doc.querySelector('.outline').open=false;
   if(node.matches('.set,.approval'))node.open=true;
 }else{
   highlight(null);
   if(entry)restoreList(entry);
   else if(!restore&&id!=='main'){
    savedOnly=id==='saved';reset();
    if(anchor){
     const match=data.find(a=>'toc-'+a.group===anchor.id);
     if(match){kind=match.kind;audience.value=match.focus}
     else kind=({policies:'Policy',sops:'SOP',guides:'Guide'})[id]||''
    }
   }
   $('saved').hidden=!savedOnly;document.querySelector('.intro').hidden=savedOnly;
   filter()
 }
 for(const n of all('.navbar nav a'))n.removeAttribute('aria-current');
 const nav=doc?.id==='starter-sets'?'sets':!doc&&savedOnly?'saved':'home';
 $('nav-'+nav).setAttribute('aria-current','page');
 document.title=(doc?doc.querySelector('h1')?.textContent||'Resources':savedOnly?'Saved documents':'Cybersecurity library')+' · InfoSecPolicies';
 if(!entry&&restore&&savedOnly){try{history.replaceState(null,'','#saved')}catch{}}
 if(entry){window.scrollTo(0,entry.y);return}
 if(doc&&node!==doc||anchor||id==='catalogue'){
   const dest=anchor||id==='catalogue'?$('catalogue'):node;
   dest.scrollIntoView({block:'start'});
 }else window.scrollTo(0,0);
}
window.addEventListener('hashchange',()=>route(true));
document.addEventListener('click',async e=>{
 const a=e.target.closest('a[href^="#"]');
 if(a&&!e.defaultPrevented&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&!e.shiftKey){
  if(a.hash===location.hash){e.preventDefault();route()}
  else rememberList()
 }
 const print=e.target.closest('.print');if(print)window.print();
 const share=e.target.closest('.share');
 if(share){
  const link='@@SITE@@#'+share.dataset.url;
  try{await navigator.clipboard.writeText(link);note('Link copied')}catch{window.prompt('Copy this document link',link)}
 }
});
document.addEventListener('keydown',e=>{
 if(e.key==='/'&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&!/INPUT|TEXTAREA|SELECT/.test(e.target.tagName)){
  e.preventDefault();
  if(activeDoc||savedOnly){rememberList();location.hash='overview';setTimeout(()=>query.focus(),40)}
  else query.focus()
 }
});
let printRows=[];
window.addEventListener('beforeprint',()=>{
 if(!activeDoc)return;
 printRows=Array.from(activeDoc.querySelectorAll('details.approval:not([open]),details.set:not([open])'));
 printRows.forEach(el=>el.open=true);
});
window.addEventListener('afterprint',()=>{printRows.forEach(el=>el.open=false);printRows=[]});
if('scrollRestoration' in history)history.scrollRestoration='manual';
if(location.protocol==='file:'&&!location.pathname.endsWith('/index.html')){
 for(const a of all('a[download]'))a.href='@@SITE@@'+a.getAttribute('href')
}
route();
</script>
</body></html>
"""

if __name__ == "__main__":
    generate()
