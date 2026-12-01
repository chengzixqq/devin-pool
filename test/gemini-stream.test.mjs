import test from 'node:test';
import assert from 'node:assert/strict';
import { sseToGemini } from '../src/gemini.mjs';
async function* bytes(text) { for (const byte of Buffer.from(text)) yield Uint8Array.of(byte); }
test('Gemini SSE preserves UTF8 deltas, finish and usage', async () => {
  const input = [{choices:[{delta:{content:'你好'}}]}, {choices:[{delta:{},finish_reason:'stop'}]}, {choices:[],usage:{prompt_tokens:3,completion_tokens:2,total_tokens:5}}].map(x=>`data: ${JSON.stringify(x)}\r\n\r\n`).join('')+'data: [DONE]';
  const events=[]; let usage;
  for await (const e of sseToGemini('test',bytes(input),10000,u=>usage=u)) events.push(e);
  assert.equal(events[0].candidates[0].content.parts[0].text,'你好');
  assert.equal(events[1].candidates[0].finishReason,'STOP');
  assert.equal(events[2].usageMetadata.totalTokenCount,5);
  assert.equal(usage.total_tokens,5);
});
test('rejects truncated and malformed streams',async()=>{
  for (const text of ['data: {oops}\n','data: {"choices":[]}\n']) {
    await assert.rejects(async()=>{for await(const e of sseToGemini('test',bytes(text))){};});
  }
});
