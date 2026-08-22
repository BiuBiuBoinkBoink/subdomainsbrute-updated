# Passive subdomain discovery via crt.sh (Certificate Transparency logs).
# Runs once at startup in the main process; results are dropped into tmp_dir
# as another *.txt file so subDomainsBrute.py's existing merge step picks
# them up automatically alongside the brute-force output.

import json
import asyncio
import urllib.request
import dns.asyncresolver


def fetch_crtsh_names(domain, timeout=15):
    url = 'https://crt.sh/?q=%25.{}&output=json'.format(domain)
    req = urllib.request.Request(url, headers={'User-Agent': 'subDomainsBrute-privasi'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode('utf-8', errors='ignore'))
    except Exception:
        return set()

    suffix = '.' + domain
    labels = set()
    for entry in data:
        raw = entry.get('name_value', '')
        for name in raw.split('\n'):
            name = name.strip().lower().lstrip('*.')
            if name.endswith(suffix):
                label = name[:-len(suffix)]
                if label:
                    labels.add(label)
    return labels


async def _resolve_one(sem, resolver, sub, domain, results):
    async with sem:
        try:
            async with asyncio.timeout(6):
                answers = await resolver.resolve(sub + '.' + domain, 'A')
            ips = ', '.join(sorted(a.address for a in answers))
            results.append((sub, ips))
        except Exception:
            pass


async def resolve_crtsh_subs(labels, domain, dns_servers, concurrency=50):
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = dns_servers
    sem = asyncio.Semaphore(concurrency)
    results = []
    tasks = [_resolve_one(sem, resolver, sub, domain, results) for sub in labels]
    if tasks:
        await asyncio.gather(*tasks)
    return results


def run_crtsh(domain, dns_servers, tmp_dir):
    labels = fetch_crtsh_names(domain)
    if not labels:
        return 0
    loop = asyncio.new_event_loop()
    try:
        results = loop.run_until_complete(resolve_crtsh_subs(labels, domain, dns_servers))
    finally:
        loop.close()
    if results:
        out_path = '{}/{}_crtsh.txt'.format(tmp_dir, domain)
        with open(out_path, 'w') as f:
            for sub, ips in results:
                f.write((sub + '.' + domain).ljust(30) + '\t' + ips + '\n')
    return len(results)
