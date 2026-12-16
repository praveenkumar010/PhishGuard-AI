"""UCI PhiUSIIL domain-disjoint evaluation. Never opens submitted URLs."""
import argparse,csv,hashlib,json,pathlib,tempfile,urllib.request,zipfile
from collections import Counter
import joblib,numpy as np,tldextract
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report,confusion_matrix,roc_auc_score,average_precision_score
from detector import parse,features,assess
SOURCE='https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip'
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--csv'); args=ap.parse_args()
    ext=tldextract.TLDExtract(suffix_list_urls=(),include_psl_private_domains=True)
    seen={}; conflicts=set(); dropped=Counter()
    with tempfile.TemporaryDirectory() as d:
        if args.csv: path=pathlib.Path(args.csv); provenance={'source':'user supplied UCI-format CSV'}
        else:
            z=pathlib.Path(d)/'data.zip'
            with urllib.request.urlopen(SOURCE,timeout=180) as r,z.open('wb') as f:
                while chunk:=r.read(1024*1024): f.write(chunk)
            with zipfile.ZipFile(z) as archive:
                names=[n for n in archive.namelist() if n.lower().endswith('.csv') and 'phiusiil' in n.lower()]
                assert len(names)==1,names
                path=pathlib.Path(d)/'dataset.csv'; path.write_bytes(archive.read(names[0]))
            provenance={'source':'UCI PhiUSIIL, CC BY 4.0','url':SOURCE,'sha256':hashlib.sha256(z.read_bytes()).hexdigest()}
        with path.open(encoding='utf-8-sig',newline='') as f:
            for row in csv.DictReader(f):
                try:
                    label=int(row['label'])
                    if label not in (0,1): raise ValueError()
                    url,p,h,port,ip=parse(row['URL']); label=1-label
                    domain=ext(h); group=h if ip else '.'.join(x for x in (domain.domain,domain.suffix) if x) or h
                    key=(h,port or (443 if p.scheme=='https' else 80),p.scheme,p.path or '/',p.query,p.username,p.password)
                    if key in seen:
                        if seen[key][1]!=label: conflicts.add(key)
                        dropped['duplicates']+=1
                    else: seen[key]=(features(url),label,group)
                except (ValueError,UnicodeError,TypeError): dropped['invalid']+=1
    for k in conflicts: seen.pop(k,None)
    dropped['conflicts']=len(conflicts)
    rows=list(seen.values()); X=np.array([x for x,y,g in rows]); y=np.array([y for x,y,g in rows]); groups=np.array([g for x,y,g in rows])
    tr,te=next(GroupShuffleSplit(n_splits=1,test_size=.2,random_state=42).split(X,y,groups))
    assert not set(groups[tr]) & set(groups[te]); assert len(set(y[tr]))==len(set(y[te]))==2
    model=RandomForestClassifier(n_estimators=120,max_depth=14,min_samples_leaf=3,random_state=42,class_weight='balanced',n_jobs=2).fit(X[tr],y[tr])
    proba=model.predict_proba(X[te])[:,1]; pred=(proba>=.5).astype(int)
    m={'data':provenance['source'],'provenance':provenance,'examples':len(y),'train_examples':len(tr),'test_examples':len(te),'train_domains':len(set(groups[tr])),'test_domains':len(set(groups[te])),'overlap_domains':0,'dropped':dict(dropped),'report':classification_report(y[te],pred,labels=[0,1],output_dict=True,zero_division=0),'confusion_matrix':confusion_matrix(y[te],pred,labels=[0,1]).tolist(),'roc_auc':roc_auc_score(y[te],proba),'average_precision':average_precision_score(y[te],proba),'warning':'Dataset-specific domain holdout; no temporal validation; score uncalibrated.'}
    out=pathlib.Path('training-results'); out.mkdir(exist_ok=True)
    bundle={'model':model,'metrics':m}; joblib.dump(bundle,out/'model.joblib',compress=3)
    (out/'metrics.json').write_text(json.dumps(m,indent=2)); print(json.dumps(m,indent=2))
    assert assess('https://example.com',joblib.load(out/'model.joblib'))['host']=='example.com'
if __name__=='__main__': main()
