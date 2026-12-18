// 04 Domains with a high threat score (even if not flagged malicious)
MATCH (d:Domain)
WHERE d.score >= 3
RETURN d.name, d.score, d.malicious, d.last_seen
ORDER BY d.score DESC
LIMIT 50;
