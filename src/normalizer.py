"""Python log normalizer. Parsing outcomes are separate from ML predictions."""
import datetime as dt
import ipaddress
import re
from urllib.parse import urlsplit

APACHE = re.compile(r'^(?:(\S+)\s+)?(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"((?:[^"\\]|\\.)*)"\s+(\d{3})\s+(\d+|-)(?:\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)")?\s*$')
SYSLOG = re.compile(r'^(?:<\d{1,3}>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+([A-Za-z0-9_.\/@-]+)(?:\[(\d+)\])?:\s*(.*)$')
AUTH = {'sshd','sudo','su','login','systemd-logind','polkitd'}
MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec']

def timezone(value):
    if value in ('UTC','Z'): return dt.timezone.utc
    m = re.fullmatch(r'([+-])(\d{2}):?(\d{2})', value)
    if not m: raise ValueError('Timezone must be UTC or an offset such as +05:30.')
    hours,minutes = int(m[2]),int(m[3])
    if hours > 14 or minutes > 59 or (hours == 14 and minutes): raise ValueError('Invalid timezone offset.')
    return dt.timezone(dt.timedelta(minutes=(hours*60+minutes)*(1 if m[1]=='+' else -1)))

def iso(value):
    return value.astimezone(dt.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

def is_ip(value):
    try: ipaddress.ip_address(value); return True
    except ValueError: return False

def clean(value):
    return None if value in (None,'','-') else re.sub(r'\\(["\\])',r'\1',value)

def parse_line(raw, source_file='pasted.log', line_number=1, document_index=1,
               year=2021, timezone_offset='+00:00', apache_host=None, format='auto'):
    if not 1970 <= int(year) <= 9999: raise ValueError('Invalid syslog year.')
    tz = timezone(timezone_offset)
    if format not in ('auto','apache_access','linux_auth','linux_syslog'): raise ValueError('Unsupported parser selection.')
    raw = raw.rstrip('\r\n')
    if '\x00' in raw: raise ValueError('Null byte in text log.')
    event = dict(schema_version='1.0',event_id=f'{document_index}:{line_number}',
                 source_file=source_file,line_number=line_number,timestamp_utc=None,
                 host=None,log_type=None,event_type=None,service=None,source_ip=None,
                 username=None,outcome='unknown',details={},raw_line=raw,warnings=[])
    m = APACHE.fullmatch(raw.strip()) if format in ('auto','apache_access') else None
    if m:
        vhost,address,identity,user,stamp,request,status,size,referrer,agent = m.groups()
        t = re.fullmatch(r'(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})',stamp)
        if not t: raise ValueError('Unsupported Apache timestamp.')
        value = dt.datetime(int(t[3]),MONTHS.index(t[2])+1,int(t[1]),int(t[4]),int(t[5]),int(t[6]),tzinfo=timezone(t[7]))
        status = int(status)
        if not 100 <= status <= 599: raise ValueError('HTTP status must be between 100 and 599.')
        response_bytes = None if size == '-' else int(size)
        if response_bytes is not None and response_bytes > 2**53-1: raise ValueError('Response byte count is too large.')
        event.update(timestamp_utc=iso(value),host=clean(vhost) or apache_host,
                     log_type='apache_access',event_type='http_request',service='http',
                     source_ip=address if is_ip(address) else None,username=clean(user),
                     outcome='failure' if status>=400 else 'success' if 200<=status<300 else 'informational')
        if not event['source_ip']: event['warnings'].append('Apache client is a hostname, preserved in details.client_address.')
        request=clean(request); method=path=query=protocol=None
        if request:
            parts=re.fullmatch(r'(\S+)\s+(\S+)(?:\s+(HTTP/\d(?:\.\d)?))?',request)
            if parts:
                method,target,protocol=parts.groups()
                if target.lower().startswith(('http://','https://')):
                    url=urlsplit(target);path=url.path or '/';query=url.query or None
                else:
                    pieces=target.split('?',1);path=pieces[0];query=pieces[1] or None if len(pieces)>1 else None
            else: event['warnings'].append('Request fields could not be separated; original request retained.')
        else: event['warnings'].append('No request text is recorded; other fields retained.')
        event['details']=dict(method=method,path=path,query=query,protocol=protocol,status_code=status,
                              response_bytes=response_bytes,client_address=address,identity=clean(identity),
                              request=request,referrer=clean(referrer),user_agent=clean(agent))
        return event
    m=SYSLOG.fullmatch(raw.strip()) if format!='apache_access' else None
    if not m: raise ValueError('No supported format matched. Expected Apache access or Linux syslog/auth syntax.')
    stamp,host,service,pid,message=m.groups()
    legacy=re.fullmatch(r'([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})',stamp)
    if legacy:
        value=dt.datetime(int(year),MONTHS.index(legacy[1])+1,int(legacy[2]),int(legacy[3]),int(legacy[4]),int(legacy[5]),tzinfo=tz)
        context=dict(year_source='supplied',timezone_source='supplied',year=int(year),timezone_offset=timezone_offset)
        event['warnings'].append('The syslog year and timezone come from supplied context.')
    else:
        value=dt.datetime.fromisoformat(stamp.replace('Z','+00:00'))
        embedded=value.tzinfo is not None
        if not embedded: value=value.replace(tzinfo=tz);event['warnings'].append('The syslog timezone comes from supplied context.')
        if not 1970<=value.year<=9999: raise ValueError('Invalid timestamp year.')
        context=dict(year_source='embedded',timezone_source='embedded' if embedded else 'supplied',timezone_offset=stamp[-6:] if embedded and not stamp.endswith('Z') else 'Z' if embedded else timezone_offset)
    auth_name=bool(re.search(r'(?:^|[._-])auth(?:[._-]|$)',source_file.replace('\\','/').split('/')[-1],re.I))
    source_name=source_file.replace('\\\\','/').split('/')[-1].lower()
    syslog_name=source_name=='syslog' or source_name.startswith('syslog.')
    family='linux_auth' if auth_name or format=='linux_auth' or (service in AUTH and not syslog_name) else 'linux_syslog'
    if format=='linux_syslog': family='linux_syslog'
    event.update(timestamp_utc=iso(value),host=host,service=service,log_type=family,event_type='service_message')
    event['details']=dict(process_id=int(pid) if pid else None,message=message,original_timestamp=stamp,timestamp_context=context)
    login=re.match(r'^(Failed|Accepted) (\S+) for (invalid user )?(.+?) from (\S+) port (\d+)(?:\s|$)',message) if service=='sshd' else None
    invalid=re.match(r'^Invalid user (.+?) from (\S+)(?: port (\d+))?(?:\s|$)',message) if service=='sshd' else None
    if login:
        if not is_ip(login[5]) or not 0<=int(login[6])<=65535: raise ValueError('Invalid SSH address or port.')
        event.update(event_type='login_attempt',outcome='success' if login[1]=='Accepted' else 'failure',username=login[4],source_ip=login[5])
        event['details'].update(authentication_method=login[2],invalid_user=bool(login[3]),source_port=int(login[6]))
    elif invalid:
        if not is_ip(invalid[2]) or (invalid[3] and int(invalid[3])>65535): raise ValueError('Invalid SSH address or port.')
        event.update(event_type='invalid_user',outcome='failure',username=invalid[1],source_ip=invalid[2])
        event['details'].update(invalid_user=True,source_port=int(invalid[3]) if invalid[3] else None)
    elif 'session opened for user ' in message or 'session closed for user ' in message:
        opened='session opened for user ' in message
        user=re.search(r'session (?:opened|closed) for user ([^\s(]+)',message)
        event.update(event_type='session_start' if opened else 'session_end',outcome='success' if opened else 'informational',username=user[1] if user else None)
    elif 'authentication failure' in message:
        user=re.search(r'(?:^|\s)user=([^\s]+)',message);ip=re.search(r'(?:^|\s)rhost=([^\s]+)',message)
        event.update(event_type='authentication_failure',outcome='failure',username=user[1] if user else None,source_ip=ip[1] if ip and is_ip(ip[1]) else None)
    elif service=='sudo' and 'COMMAND=' in message:
        user=re.match(r'\s*([^\s:]+)\s*:',message);target=re.search(r'(?:^|[;\s])USER=([^\s;]+)',message)
        event.update(event_type='privilege_command',username=user[1] if user else None)
        event['details'].update(target_user=target[1] if target else None,command=message.split('COMMAND=',1)[1])
    return event

def parse_documents(documents, **options):
    timezone(options.get('timezone_offset','+00:00'))
    year=int(options.get('year',2021))
    if not 1970<=year<=9999: raise ValueError('Invalid syslog year.')
    events=[];rejected=[];blank=0;total=0
    for number,document in enumerate(documents,1):
        for line_number,raw in enumerate(document['text'].lstrip('\ufeff').splitlines(),1):
            total+=1
            if not raw.strip():blank+=1;continue
            try:
                settings={**options}
                if document.get('hostHint'):settings['apache_host']=document['hostHint']
                events.append(parse_line(raw,document.get('name','pasted.log'),line_number,number,**settings))
            except (ValueError,OverflowError) as error:
                rejected.append(dict(source_file=document.get('name','pasted.log'),line_number=line_number,raw_line=raw,reason=str(error)))
    return dict(events=events,diagnostics=rejected,summary=dict(input_lines=total,parsed_events=len(events),rejected_lines=len(rejected),blank_lines=blank))
