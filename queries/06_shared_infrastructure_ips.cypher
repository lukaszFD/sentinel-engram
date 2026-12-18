// 06 Shared infrastructure: IPs with many domains
MATCH (d:Domain)-[:RESOLVES_TO]->(i:IP)
WITH i, collect(d.name) AS domains, count(d) AS n
WHERE n > 3
RETURN i.addr, n, domains[..10] AS sample
ORDER BY n DESC
LIMIT 25;
