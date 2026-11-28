"""Analyst-authored ATT&CK context; never an input to Random Forest."""
MAPPINGS={
    'dirb':dict(id='T1595.003',name='Active Scanning: Wordlist Scanning',url='https://attack.mitre.org/techniques/T1595/003/'),
    'webshell_upload':dict(id='T1505.003',name='Server Software Component: Web Shell',url='https://attack.mitre.org/techniques/T1505/003/'),
    'webshell_cmd':dict(id='T1505.003',name='Server Software Component: Web Shell',url='https://attack.mitre.org/techniques/T1505/003/')}

def reference_tags(labels):
    result={}
    for label in labels:
        if label in MAPPINGS:
            tag={**MAPPINGS[label],'basis':'Kyoushi annotation mapped by project authors; not a model prediction','source_label':label}
            result[tag['id']]=tag
    return list(result.values())

def candidate_tags(event,prediction):
    d=event['details'];path=(d.get('path') or '').lower();query=d.get('query') or ''
    if prediction==1 and '/wp-content/uploads/' in path and path.endswith('.php') and 'wp_meta=' in query:
        return [{**MAPPINGS['webshell_cmd'],'basis':'Candidate from PHP upload path plus wp_meta parameter; requires review. Separate rule, not learned technique classification.'}]
    return []
