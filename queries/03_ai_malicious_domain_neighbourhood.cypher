// 03 AI-malicious domains with their IPs, sources and lists (Graph)
MATCH (d:Domain {malicious: true})-[r]-(x)
RETURN d, r, x
LIMIT 150;
