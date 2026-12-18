// 07 Domains sharing an IP with an AI-malicious domain (Graph)
MATCH (bad:Domain {malicious: true})-[:RESOLVES_TO]->(i:IP)<-[:RESOLVES_TO]-(other:Domain)
WHERE other <> bad
RETURN bad, i, other
LIMIT 100;
