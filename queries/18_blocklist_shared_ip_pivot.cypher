// 18 Unlisted domains sharing an IP with a malware / phishing listed domain (Graph)
MATCH (bad:Domain)-[:LISTED_ON]->(b:Blocklist)
WHERE b.slug =~ '.*(malware|phishing).*'
MATCH (bad)-[:RESOLVES_TO]->(i:IP)<-[:RESOLVES_TO]-(other:Domain)
WHERE other <> bad AND NOT (other)-[:LISTED_ON]->()
RETURN bad, i, other
LIMIT 100;
