package stream

// Each node is a fact. Two facts belong to one connected component when they
// share a relationship, including indirect links and reused transaction IDs.
// Build on all events to cluster the physical reads. Rebuild on visible events
// at query time so a future or not-yet-known edge cannot join two histories.
type components struct {
	owners map[relationKey]int
	parent []int // A root stores its negative component size.
}

func (c *components) root(id int) int {
	for c.parent[id] >= 0 {
		next := c.parent[id]
		if c.parent[next] >= 0 {
			c.parent[id] = c.parent[next]
		}
		id = next
	}
	return id
}

func (c *components) add(refs []relationKey) int {
	if c.owners == nil {
		c.owners = make(map[relationKey]int)
	}
	id := len(c.parent)
	c.parent = append(c.parent, -1)
	for _, ref := range refs {
		prev, ok := c.owners[ref]
		if !ok {
			c.owners[ref] = id
			continue
		}
		x, y := c.root(id), c.root(prev)
		if x == y {
			continue
		}
		if c.parent[x] > c.parent[y] {
			x, y = y, x
		}
		c.parent[x] += c.parent[y]
		c.parent[y] = x
	}
	return id
}
