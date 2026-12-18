// 05 Threat score distribution
MATCH (d:Domain)
WHERE d.score IS NOT NULL
RETURN d.score, count(*) AS domains
ORDER BY d.score DESC;
