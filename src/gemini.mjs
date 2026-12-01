// Google Gemini generateContent <-> OpenAI chat.completions protocol bridge.
// Supports multimodal (inline images), function calling (tools + tool history),
// and thought-signature echo so agentic multi-turn loops survive translation.
import { randomUUID } from 'node:crypto';
import { limitKind, providerBackoff } from './backoff.mjs';

const text = p => (typeof p?.text === 'string' ? p.text : '');
const partToText = c => Array.isArray(c?.parts) ? c.parts.map(text).join('') : '';
const roleOf = r => (r === 'model' || r === 'assistant') ? 'assistant' : 'user';

// schema type values: Gemini JSON-schema uses UPPERCASE, OpenAI uses lowercase.
function normSchema(node) {
  if (Array.isArray(node)) return node.map(normSchema);
  if (!node || typeof node !== 'object') return node;
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    if (k === 'type' && typeof v === 'string') out[k] = v.toLowerCase();
    else if (v && typeof v === 'object') out[k] = normSchema(v);
    else out[k] = v;
  }
  return out;
}

const inlineOf = p => p?.inlineData || p?.inline_data;
const fcallOf = p => p?.functionCall || p?.function_call;
const frespOf = p => p?.functionResponse || p?.function_response;

// One Gemini content part -> OpenAI content chunk(s). Images become image_url
// data URIs because the upstream only honors the OpenAI image format.
function partToChunk(p) {
  const inline = inlineOf(p);
  if (inline?.data) {
    const mime = inline.mimeType || inline.mime_type || 'image/png';
    return { type: 'image_url', image_url: { url: `data:${mime};base64,${inline.data}` } };
  }
  return null;
}

const safeName = n => String(n || 'tool').replace(/[^a-zA-Z0-9_-]/g, '_');
// Gemini carries no tool-call ids; synthesize stable ones from the function
// name so the tool result can be correlated across the round-trip.
const synthId = (name, i) => `call_${safeName(name)}${i ? '_' + i : ''}`;

export function geminiToChat(model, body) {
  const messages = [];
  const sys = partToText(body?.systemInstruction) || partToText(body?.system_instruction);
  if (sys) messages.push({ role: 'system', content: sys });

  // Gemini carries no tool-call ids. We pair a functionCall with its following
  // functionResponse by per-name occurrence index: the Nth call and the Nth
  // response for the same function share the id `call_<name>` (first) or
  // `call_<name>_<n>`. Counters persist across the whole `contents` array.
  const seenCallNames = new Map();
  const seenRespNames = new Map();
  const take = (map, name) => { const i = map.get(name) || 0; map.set(name, i + 1); return i; };

  for (const c of body?.contents || []) {
    const parts = Array.isArray(c.parts) ? c.parts : [];
    const role = roleOf(c.role);

    // 1) function responses -> OpenAI `tool` messages
    const fresps = parts.filter(frespOf);
    if (fresps.length) {
      for (const fp of fresps) {
        const fr = frespOf(fp);
        const name = safeName(fr.name);
        const i = take(seenRespNames, name);
        let payload = fr.response;
        if (payload && typeof payload === 'object') payload = payload.result ?? payload.content ?? payload.output ?? payload;
        if (typeof payload !== 'string') payload = JSON.stringify(payload ?? '');
        messages.push({ role: 'tool', tool_call_id: synthId(name, i), content: String(payload) });
      }
      continue; // a functionResponse turn has no user/assistant surface
    }

    // 2) function calls (model turn) -> assistant message with tool_calls
    const fcals = parts.filter(fcallOf);
    if (fcals.length && role === 'assistant') {
      const tool_calls = [];
      let sig = null;
      const textParts = parts.filter(p => p.text !== undefined && !p.thought).map(p => p.text);
      const thoughtParts = parts.filter(p => p.thought).map(p => p.text);
      for (const p of parts) {
        const s = p.thoughtSignature || p.thought_signature;
        if (s && !sig) sig = s;
        const fc = fcallOf(p);
        if (!fc) continue;
        const name = safeName(fc.name);
        const i = take(seenCallNames, name);
        let args = fc.args ?? fc.arguments ?? {};
        if (typeof args !== 'string') args = JSON.stringify(args);
        tool_calls.push({ id: synthId(name, i), type: 'function', function: { name, arguments: args } });
      }
      const msg = { role: 'assistant', content: textParts.join('') || '', tool_calls };
      if (thoughtParts.length) msg.reasoning_content = thoughtParts.join('');
      if (sig) msg.reasoning_signature = sig;
      messages.push(msg);
      continue;
    }

    // 3) ordinary user/assistant turn, possibly multimodal
    const chunks = [];
    for (const p of parts) {
      if (p.thought) continue;
      if (p.text !== undefined) chunks.push({ type: 'text', text: String(p.text) });
      else { const ch = partToChunk(p); if (ch) chunks.push(ch); }
    }
    if (!chunks.length) continue;
    const hasMedia = chunks.some(ch => ch.type !== 'text');
    const onlyText = chunks.every(ch => ch.type === 'text');
    const content = (onlyText && !hasMedia) ? chunks.map(ch => ch.text).join('') : chunks;
    messages.push({ role, content });
  }
  if (!messages.length) throw Object.assign(new Error('contents 不能为空'), { status: 400 });

  const g = body?.generationConfig || body?.generation_config || {};
  const out = { model, messages, stream: !!body?.__stream };
  if (g.maxOutputTokens ?? g.max_output_tokens) out.max_tokens = g.maxOutputTokens ?? g.max_output_tokens;
  if (g.temperature !== undefined) out.temperature = g.temperature;
  if (g.topP !== undefined || g.top_p !== undefined) out.top_p = g.topP ?? g.top_p;
  const lvl = g.thinkingConfig?.thinkingLevel || g.thinking_config?.thinking_level || g.thinkingBudget;
  if (typeof lvl === 'string' && /^(minimal|low|medium|high|xhigh)$/i.test(lvl)) out.reasoning_effort = lvl.toLowerCase();

  // tools: functionDeclarations -> OpenAI tools
  const tools = [];
  for (const t of body?.tools || []) {
    const decls = t.functionDeclarations || t.function_declarations || [];
    for (const fd of decls) {
      if (!fd?.name) continue;
      const fn = { name: safeName(fd.name) };
      if (fd.description) fn.description = fd.description;
      const params = fd.parameters ?? fd.parametersJsonSchema ?? fd.parameters_json_schema;
      if (params) fn.parameters = normSchema(params);
      tools.push({ type: 'function', function: fn });
    }
  }
  if (tools.length) out.tools = tools;

  // toolConfig.functionCallingConfig -> tool_choice
  const tc = body?.toolConfig || body?.tool_config;
  const fcc = tc?.functionCallingConfig || tc?.function_calling_config;
  if (fcc?.mode && tools.length) {
    const mode = String(fcc.mode).toUpperCase();
    const allowed = fcc.allowedFunctionNames || fcc.allowed_function_names || [];
    if (mode === 'ANY' || mode === 'REQUIRED') {
      out.tool_choice = allowed.length === 1
        ? { type: 'function', function: { name: safeName(allowed[0]) } }
        : 'required';
    } else if (mode === 'NONE') out.tool_choice = 'none';
    else if (mode === 'AUTO') out.tool_choice = 'auto';
  }
  return out;
}

// Finish reason: a function call in Gemini is a normal STOP turn.
const finishMap = fr => ({ stop: 'STOP', length: 'MAX_TOKENS', tool_calls: 'STOP', content_filter: 'SAFETY' })[fr] || 'STOP';

export function chatToGemini(model, chat) {
  const choice = chat?.choices?.[0] || {};
  const msg = choice.message || {};
  const parts = [];
  if (msg.reasoning_content) parts.push({ text: msg.reasoning_content, thought: true });
  const content = msg.content ?? '';
  if (content) parts.push({ text: content });

  const tcs = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
  const sig = msg.reasoning_signature || msg.devin_thinking?.find(t => t?.signature)?.signature || null;
  tcs.forEach((tc, i) => {
    let args = {};
    try { args = JSON.parse(tc.function?.arguments || '{}'); } catch { args = {}; }
    const part = { functionCall: { name: tc.function?.name || 'tool', args } };
    // Thought signatures belong on the first functionCall part per Gemini spec.
    if (sig && i === 0) part.thoughtSignature = sig;
    parts.push(part);
  });
  if (!parts.length) parts.push({ text: '' });

  const u = chat?.usage || {};
  return {
    candidates: [{ content: { role: 'model', parts }, finishReason: finishMap(choice.finish_reason), index: 0, safetyRatings: [] }],
    usageMetadata: {
      promptTokenCount: u.prompt_tokens || 0,
      candidatesTokenCount: u.completion_tokens || 0,
      totalTokenCount: u.total_tokens || 0,
      ...(u.prompt_tokens_details?.cached_tokens ? { cachedContentTokenCount: u.prompt_tokens_details.cached_tokens } : {}),
    },
    modelVersion: model,
    responseId: chat?.id || randomUUID(),
  };
}

// Parse "gemini-4-carbon-low:generateContent" / ":streamGenerateContent" / ":countTokens"
export function parseModelAction(pathname) {
  const m = pathname.match(/^\/v1beta\/models\/([^/:]+)(?::(streamGenerateContent|generateContent|countTokens))?$/);
  if (!m) return null;
  const action = m[2] || 'generateContent';
  return { model: decodeURIComponent(m[1]), stream: action === 'streamGenerateContent', action };
}

// Rough Gemini tokenizer estimate for countTokens probes: ~4 chars/token.
// Lets upstream health checks pass without burning inference quota.
export function countTokens(body) {
  const total = JSON.stringify(body?.contents ?? body ?? '').length;
  return { totalTokens: Math.max(1, Math.ceil(total / 4)) };
}

// Translate each upstream SSE event without buffering the complete response.
export async function* sseToGemini(model, stream, maxBytes = 8 * 1024 * 1024, onUsage = null) {
  const decoder = new TextDecoder();
  let buf = '', size = 0, done = false;
  const fail = (message, code) => Object.assign(new Error(message), { status: 502, code });
  function convert(line) {
    if (!line.startsWith('data:')) return;
    const raw = line.slice(5).trim();
    if (!raw) return;
    if (raw === '[DONE]') { done = true; return; }
    let obj;
    try { obj = JSON.parse(raw); } catch { throw fail('上游 SSE JSON 不合法', 'malformed_sse'); }
    if (obj.error) {
      if (Number(obj.error.code) === 429 || obj.error.status === 'RESOURCE_EXHAUSTED')
        throw providerBackoff(null, limitKind(obj.error));
      throw fail('上游流式错误', 'upstream_error');
    }
    const c = obj.choices?.[0], d = c?.delta || {}, parts = [];
    if (d.reasoning_content) parts.push({ text: d.reasoning_content, thought: true });
    if (d.content) parts.push({ text: d.content });
    // streaming tool call fragments -> functionCall parts
    const dtcs = Array.isArray(d.tool_calls) ? d.tool_calls : [];
    const dsig = d.reasoning_signature || null;
    dtcs.forEach((tc, i) => {
      let args = {};
      const rawArgs = tc.function?.arguments;
      if (typeof rawArgs === 'string') { try { args = JSON.parse(rawArgs); } catch { args = rawArgs ? { partial: rawArgs } : {}; } }
      else if (rawArgs && typeof rawArgs === 'object') args = rawArgs;
      const part = { functionCall: { name: tc.function?.name || 'tool', args } };
      if (dsig && i === 0) part.thoughtSignature = dsig;
      parts.push(part);
    });
    const result = { candidates: [], modelVersion: model, ...(obj.id ? { responseId: obj.id } : {}) };
    if (parts.length || c?.finish_reason) result.candidates.push({
      index: c?.index || 0, content: { role: 'model', parts },
      ...(c?.finish_reason ? { finishReason: finishMap(c.finish_reason) } : {}),
    });
    if (obj.usage) {
      onUsage?.(obj.usage);
      result.usageMetadata = chatToGemini(model, { usage: obj.usage }).usageMetadata;
    }
    if (result.candidates.length || result.usageMetadata) return result;
  }
  for await (const chunk of stream) {
    size += chunk.length;
    if (size > maxBytes) throw fail('流式响应超过限制', 'response_too_large');
    buf += decoder.decode(chunk, { stream: true });
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, ''); buf = buf.slice(i + 1);
      const value = convert(line); if (value) yield value;
    }
  }
  buf += decoder.decode();
  if (buf.trim()) { const value = convert(buf.replace(/\r$/, '')); if (value) yield value; }
  if (!done) throw fail('上游流缺少完成事件', 'incomplete_stream');
}
