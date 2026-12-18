// 14 Gap: flagged by the AI, on no blocklist (possibly new threat)
MATCH (d:Domain {malicious: true})
WHERE NOT (d)-[:LISTED_ON]->()
RETURN d.name, d.score, d.last_seen;
