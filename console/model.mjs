// Browser-only sample data. This module does not connect to a Moirai instance.
export const notes = Object.freeze([
  { id: 'note:001', title: 'Designing for connected knowledge', category: 'Research', author: 'Alex Morgan', connections: 3 },
  { id: 'note:002', title: 'The shape of a useful question', category: 'Ideas', author: 'Sam Rivera', connections: 1 },
  { id: 'note:003', title: 'A field guide to retrieval', category: 'Engineering', author: 'Jordan Lee', connections: 1 },
  { id: 'note:004', title: 'Finding patterns in small datasets', category: 'Research', author: 'Alex Morgan', connections: 1 },
  { id: 'note:005', title: 'When context changes the answer', category: 'Ideas', author: 'Taylor Chen', connections: 0 },
  { id: 'note:006', title: 'Making relationships visible', category: 'Design', author: 'Sam Rivera', connections: 1 },
  { id: 'note:007', title: 'Exact search, explained simply', category: 'Engineering', author: 'Jordan Lee', connections: 1 },
  { id: 'note:008', title: 'A quieter workspace for thinking', category: 'Design', author: 'Taylor Chen', connections: 0 },
].map(Object.freeze));
const embeddings = [[1,.2,.1],[.8,.4,.2],[.5,.1,.9],[.9,.3,.1],[.6,.7,.2],[.7,.5,.3],[.4,.1,1],[.2,.9,.3]];
const edges = [
  { source: 'note:001', target: 'note:002', relationship: 'inspires' },
  { source: 'note:001', target: 'note:004', relationship: 'references' },
  { source: 'note:001', target: 'note:006', relationship: 'explores' },
  { source: 'note:003', target: 'note:007', relationship: 'references' },
];
export const starters = Object.freeze({
  records: { title: 'Explore records', kind: 'Relational', query: 'SELECT * FROM notes\nLIMIT 6' },
  connections: { title: 'Follow connections', kind: 'Graph', query: "NEIGHBORS 'note:001'" },
  similar: { title: 'Find similar ideas', kind: 'Exact vector', query: "SIMILAR 'note:001' TOP 5" },
});
export class QueryError extends Error {}
function limit(value, fallback) {
  const number = value === undefined ? fallback : Number(value);
  if (!Number.isInteger(number) || number < 1 || number > 50) throw new QueryError('Choose a result limit between 1 and 50.');
  return number;
}
function cosine(a, b) {
  const norm = values => Math.sqrt(values.reduce((sum, v) => sum + v * v, 0));
  return a.reduce((sum, value, i) => sum + value * b[i], 0) / (norm(a) * norm(b));
}
export function executeSample(input) {
  if (typeof input !== 'string' || input.length > 4096) throw new QueryError('Keep your sample query under 4,096 characters.');
  const query = input.trim().replace(/;$/, '').trim();
  if (!query) throw new QueryError('Add a query first, or choose one of the three starting points above.');
  const select = /^SELECT\s+\*\s+FROM\s+notes(?:\s+WHERE\s+(category|author|id)\s*=\s*'([^']{0,100})')?(?:\s+LIMIT\s+(\d+))?$/i.exec(query);
  if (select) {
    const [, key, value, count] = select;
    return notes.filter(row => !key || row[key.toLowerCase()] === value).slice(0, limit(count, 50)).map(row => ({...row}));
  }
  const graph = /^NEIGHBORS\s+'(note:\d{3})'$/i.exec(query);
  if (graph) {
    if (!notes.some(row => row.id === graph[1])) throw new QueryError('That sample note does not exist. Try note:001 through note:008.');
    return edges.filter(edge => edge.source === graph[1]).map(edge => ({id: edge.target, title: notes.find(row => row.id === edge.target).title, relationship: edge.relationship}));
  }
  const vector = /^SIMILAR\s+'(note:\d{3})'\s+TOP\s+(\d+)$/i.exec(query);
  if (vector) {
    const index = notes.findIndex(row => row.id === vector[1]);
    if (index === -1) throw new QueryError('That sample note does not exist. Try note:001 through note:008.');
    const count = limit(vector[2], 5);
    return notes.map((row, i) => ({id: row.id, title: row.title, similarity: Number(cosine(embeddings[index], embeddings[i]).toFixed(4))}))
      .filter(row => row.id !== vector[1]).sort((a, b) => b.similarity - a.similarity || a.id.localeCompare(b.id)).slice(0, count);
  }
  const combined = /^FIND NODE note WHERE category = '([^']{1,100})' SIMILAR TO '(note:\d{3})' CONNECTED TO '(note:\d{3})' LIMIT (\d+)$/i.exec(query);
  if (combined) {
    const [, category, source, connected, count] = combined;
    const ranked = executeSample(`SIMILAR '${source}' TOP 50`);
    const neighbors = new Set(executeSample(`NEIGHBORS '${connected}'`).map(row => row.id));
    return ranked.filter(row => neighbors.has(row.id) && notes.find(note => note.id === row.id).category === category).slice(0, limit(count, 5));
  }
  throw new QueryError("This preview supports the starter and walkthrough queries and SELECT * FROM notes with an optional category, author, or id filter. Open the sample query guide for examples.");
}
export function loadSaved(raw) {
  try {
    if (typeof raw !== 'string' || raw.length > 250000) return [];
    const values = JSON.parse(raw);
    if (!Array.isArray(values)) return [];
    return values.filter(item => item && typeof item.id === 'string' && /^[a-z0-9-]{1,80}$/i.test(item.id) && typeof item.name === 'string' && item.name.trim().length > 0 && item.name.length <= 60 && typeof item.query === 'string' && item.query.length <= 4096).slice(0, 30);
  } catch { return []; }
}
