// 19 Share of home domains on any blocklist
MATCH (d:Domain)
WITH count(d) AS total,
     sum(CASE WHEN EXISTS { (d)-[:LISTED_ON]->() } THEN 1 ELSE 0 END) AS listed
RETURN total, listed, round(100.0 * listed / total, 1) AS percent;
