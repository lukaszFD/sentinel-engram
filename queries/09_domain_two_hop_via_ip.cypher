// 09 Domains linked to one domain through a shared IP (edit the name)
MATCH p = (d:Domain {name: 'example.com'})-[:RESOLVES_TO]->(:IP)<-[:RESOLVES_TO]-(:Domain)
RETURN p
LIMIT 50;
