"""Recheck every supplemental reference against the packaged publisher evidence."""
from pathlib import Path
import collections,datetime,gzip,hashlib,json,tarfile
from .normalizer import parse_line
from .pipeline import read_jsonl,hash_file


def verify_references(root):
    root=Path(root).resolve();data=root/'data'
    manifest=json.loads((data/'verified_linux_manifest.json').read_text(encoding='utf-8'))
    assert hash_file(data/'verified_linux.jsonl.gz')==manifest['data_sha256']
    for source in manifest['source_files']:assert hash_file(data/source['path'])==source['sha256']
    texts={};objects={};raws={};seen=set();captures={};counts=collections.Counter()
    def path(name):
        p=(root/name).resolve()
        if not p.is_relative_to(root):raise ValueError('Reference path outside project')
        return p
    def lines(name,member=None):
        key=(name,member)
        if key not in raws:
            if member:
                with tarfile.open(path(name),'r:gz') as tar:content=tar.extractfile(member).read().decode('utf-8')
            else:content=path(name).read_text(encoding='utf-8')
            raws[key]=content.splitlines()
        return raws[key]
    def obj(name):
        if name not in objects:objects[name]=json.loads(path(name).read_text(encoding='utf-8'))
        return objects[name]
    for row in read_jsonl(data/'verified_linux.jsonl.gz'):
        assert row['event_identity'] not in seen;seen.add(row['event_identity'])
        assert hashlib.sha256((row['log_type']+'|'+row['raw_line']).encode()).hexdigest()==row['event_identity']
        raw=lines(row['raw_source_path'],row.get('archive_member'))[row['line_number']-1]
        assert raw==row['raw_line']
        captures.setdefault(row['capture'],set()).add(row['split'])
        basis=row['reference_basis'];target=row['reference_target']
        event=parse_line(raw,row['source_file'],row['line_number'],year=row['year'],format=row['log_type'])
        if basis=='publisher_explicit_event_label':
            reference=obj(row['label_source_path'])[row['label_json_index']]
            assert reference['malicious']==target
            assert reference['mitre_techniques']==row['reference_labels']
            assert event['timestamp_utc'].replace('.000Z','')==reference['@timestamp'].removesuffix('Z').split('.')[0]
            assert event['service']==reference['process']['name']
            assert str(event['details'].get('process_id') or '')==str(reference['process']['pid'] or '')
            assert event['details']['message'].strip()==reference['message'].strip()
        elif basis=='publisher_line_annotation_and_implicit_background':
            name=row['label_source_path']
            if name not in objects:objects[name]={r['line']:r['labels'] for r in map(json.loads,path(name).read_text(encoding='utf-8').splitlines())}
            annotation=objects[name].get(row['line_number'],[])
            assert target==int(bool(annotation));assert annotation==row['reference_labels']
        elif basis=='publisher_filtered_manifestation_exact_raw_match':
            assert target==1 and row['filtered_evidence']
            techniques=set()
            for reference in row['filtered_evidence']:
                assert lines(reference['filtered_source_path'])[reference['filtered_line']-1].rstrip()==raw.rstrip()
                metadata=obj(row['label_source_path'])[reference['step']]['metadata']
                assert metadata;techniques.update(metadata)
            assert sorted(techniques)==row['reference_labels']
        elif basis=='publisher_controlled_idle_pre_attack_interval':
            assert target==0 and row['reference_labels']==[]
            name=row['attack_timeline_path']
            if name not in objects:objects[name]=[json.loads(s) for s in path(name).read_text().splitlines() if s.strip()]
            start=min(datetime.datetime.fromisoformat(r['start-datetime']) for r in objects[name])
            lower=start-datetime.timedelta(minutes=30);upper=start-datetime.timedelta(seconds=5)
            assert row['background_interval']==[lower.isoformat(),upper.isoformat()]
            stamp=datetime.datetime.fromisoformat(event['timestamp_utc'].replace('Z','+00:00')).replace(tzinfo=None)
            assert lower<=stamp<=upper
        else:raise ValueError('Unrecognized reference basis')
        counts[basis]+=1
    assert len(seen)==manifest['records']
    assert all(len(splits)==1 for splits in captures.values())
    return {'verified_records':len(seen),'capture_count':len(captures),'reference_bases':dict(counts)}