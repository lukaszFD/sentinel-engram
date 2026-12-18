// 08 Everything about one domain (edit the name)
MATCH (d:Domain {name: 'example.com'})
OPTIONAL MATCH (d)-[r]-(x)
RETURN d, r, x;
