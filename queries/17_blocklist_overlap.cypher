// 17 Blocklist overlap: pairs of lists sharing domains
MATCH (a:Blocklist)<-[:LISTED_ON]-(d:Domain)-[:LISTED_ON]->(b:Blocklist)
WHERE a.slug < b.slug
RETURN a.slug, b.slug, count(d) AS shared
ORDER BY shared DESC
LIMIT 15;
