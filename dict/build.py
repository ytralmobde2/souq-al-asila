import sqlite3,re,csv,sys
DB='/tmp/dl/arramooz/data/arabicdictionary.sqlite'
def norm(s):
    s=re.sub('[ً-ْٰـ]','',s or '')
    s=re.sub('[أإآٱ]','ا',s).replace('ى','ي').replace('ة','ه').replace('ؤ','و').replace('ئ','ي').replace('ء','')
    return re.sub(r'\s+','',s).strip()
W=set()
def add(x):
    n=norm(x)
    if 2<=len(n)<=12 and re.fullmatch('[ء-ي]+',n): W.add(n)
c=sqlite3.connect(DB)
for (u,fem,mas,bp,feminable,dualable,mp,fp,single) in c.execute('select unvocalized,feminin,masculin,broken_plural,feminable,dualable,masculin_plural,feminin_plural,single from nouns'):
    add(u);add(fem);add(mas);add(single)
    for b in re.split('[،,;:]',bp or ''): add(b)
    base=re.sub('ة$','',u or '')
    if feminable: add(base+'ة'); add(base+'ات')
    if dualable: add(base+'ان'); add(base+'ين')
    if mp: add(base+'ون'); add(base+'ين')
    if fp: add(base+'ات')
for (u,) in c.execute('select unvocalized from verbs'):
    if not u: continue
    add(u)
    if not re.search('[اىي]$',u):
        for s in ['ت','تم','تن','تما','نا','وا','ا','ن','تا']: add(u+s)
    stem=u
    if u.startswith('ا'): stem=u[1:]
    elif u.startswith('أ') and len(u)==4: stem=u[1:]
    if not re.search('[اىي]$',stem):
        for p in ['ي','ت','ن','أ']: add(p+stem)
        for s in ['ون','ان','ين','ن']: add('ي'+stem+s); add('ت'+stem+s)
with open('/tmp/dl/arramooz/data/nouns/wordfreq.csv',encoding='utf8') as f:
    r=csv.reader(f,delimiter='\t');next(r)
    for row in r:
        if len(row)>1: add(row[1])
L=sorted(W)
open('/tmp/dictbuild/words.txt','w',encoding='utf8').write('\n'.join(L)+'\n')
print(len(L))
