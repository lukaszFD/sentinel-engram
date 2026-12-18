// 10 CTI sources: domains checked and flagged malicious
MATCH (d:Domain)-[:CHECKED_BY]->(s:Source)
RETURN s.name,
       count(d) AS checked,
       sum(CASE WHEN d.malicious THEN 1 ELSE 0 END) AS malicious
ORDER BY malicious DESC, checked DESC;
