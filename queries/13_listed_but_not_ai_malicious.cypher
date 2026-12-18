// 13 Gap: on a malware / phishing list, but not flagged by the AI
MATCH (d:Domain)-[:LISTED_ON]->(b:Blocklist)
WHERE b.slug =~ '.*(malware|phishing).*' AND NOT coalesce(d.malicious, false)
RETURN d.name, collect(b.slug) AS lists, d.score;
