import test from 'node:test';
import assert from 'node:assert/strict';
import { executeSample, loadSaved, notes, starters } from './model.mjs';
test('sample starters execute with stable results',()=>{
  assert.equal(executeSample(starters.records.query).length,6);
  assert.deepEqual(executeSample(starters.connections.query).map(row=>row.id),['note:002','note:004','note:006']);
  const results=executeSample(starters.similar.query);
  assert.equal(results.length,5);assert.equal(results[0].id,'note:004');
  assert.ok(results.every((row,index)=>row.id!=='note:001'&&row.similarity<=1&&(index===0||results[index-1].similarity>=row.similarity)));
});
test('filters and empty results work without mutating sample data',()=>{
  const results=executeSample("SELECT * FROM notes WHERE category = 'Research' LIMIT 1");
  assert.equal(results.length,1);results[0].title='changed';assert.notEqual(notes[0].title,'changed');
  assert.deepEqual(executeSample("SELECT * FROM notes WHERE category = 'Missing'"),[]);
  assert.deepEqual(executeSample("NEIGHBORS 'note:008'"),[]);
});
test('unsupported, excessive, and mutation queries fail rather than claim execution',()=>{
  for(const query of ['', 'DROP TABLE notes', 'SELECT * FROM secret', 'SELECT * FROM notes LIMIT 0', 'SELECT * FROM notes LIMIT 51', "SIMILAR 'note:999' TOP 5", 'x'.repeat(4097), 'SELECT * FROM notes; DROP TABLE notes'])assert.throws(()=>executeSample(query));
});
test('saved query storage is bounded and rejects malformed data',()=>{
  for(const raw of ['{','null','{}','[null]', 'x'.repeat(250001)])assert.deepEqual(loadSaved(raw),[]);
  const valid={id:'a',name:'Research',query:starters.records.query};assert.deepEqual(loadSaved(JSON.stringify([valid])),[valid]);
  assert.equal(loadSaved(JSON.stringify(Array(40).fill(valid))).length,30);
  assert.deepEqual(loadSaved(JSON.stringify([{...valid,id:'<script>'},{...valid,name:''},{...valid,query:4} ])),[]);
});
test('unified walkthrough combines filter, outgoing links, and exact ranking',()=>{
  const query="FIND NODE note WHERE category = 'Research' SIMILAR TO 'note:001' CONNECTED TO 'note:001' LIMIT 5";
  const results=executeSample(query);
  assert.deepEqual(results.map(row=>row.id),['note:004']);
  assert.equal(results[0].similarity,0.9923);
  assert.deepEqual(executeSample(query.replace("'Research'","'Missing'")),[]);
  assert.throws(()=>executeSample(query.replace('LIMIT 5','LIMIT 51')));
});
