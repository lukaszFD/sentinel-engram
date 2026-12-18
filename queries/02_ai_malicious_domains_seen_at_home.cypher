// 02 AI-malicious domains seen at home (worst first)
MATCH (d:Domain {malicious: true, seen_home: true})
RETURN d.name, d.score, d.last_seen
ORDER BY d.score DESC
LIMIT 50;
