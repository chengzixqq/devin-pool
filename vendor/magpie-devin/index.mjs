// Gateway protocol codec adapted from Magpie. See LICENSE, NOTICE.md and ../PROVENANCE.md.

import { Buffer } from "node:buffer";

import { createHash, createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";

import { STATUS_CODES } from "node:http";

import { gunzipSync, gzipSync } from "node:zlib";

const claudeModel = (id) => /^claude[-_]/i.test(bare(id))

// SWE-2's native CLI also replays signed reasoning, with origin "sealed".
// Responses carries this provider state without labelling it Anthropic.
const sweModel = (id) => /^swe-2(?:-|$)/i.test(bare(id))

const CHAT_RPC = "/exa.api_server_pb.ApiServerService/GetChatMessage"

// the CLI the requests say they come from
const CLI_VERSION = "3000.11.3"

// ---- models ---------------------------------------------------------------------

// Devin's list as `devin models list --format json` gave it (2026-11-05),
// less Adaptive and Fusion, which route between models inside Devin's own
// agent and aren't served by the API: family id, label, aliases, and each
// variant's id, label, context and output. Inkling and Claude Sonnet 4.5,
// gone from that list, stay for the accounts still offered them. The
// account's own list, from Devin (GetCliModelConfigs) or else the CLI,
// replaces it.
const SNAPSHOT = [
  ["swe-2","SWE-2",["swe"],[["swe-2-high","SWE-2 High",262000,128000],["swe-2-medium","SWE-2 Medium",262000,128000],["swe-2-max","SWE-2 Max",262000,128000]]],
  ["swe-2-flash","SWE-2 Flash",[],[["swe-2-flash-medium","SWE-2 Flash Medium",262144,131072],["swe-2-flash-high","SWE-2 Flash High",262144,131072],["swe-2-flash-max","SWE-2 Flash Max",262144,131072]]],
  ["claude-fable-5-1","Claude Fable 5.1",["fable"],[["claude-fable-5-1-medium","Claude Fable 5.1 Medium",1000000,128000],["claude-fable-5-1-low","Claude Fable 5.1 Low",1000000,128000],["claude-fable-5-1-high","Claude Fable 5.1 High",1000000,128000],["claude-fable-5-1-xhigh","Claude Fable 5.1 XHigh",1000000,128000],["claude-fable-5-1-max","Claude Fable 5.1 Max",1000000,128000]]],
  ["claude-opus-5-5","Claude Opus 5.5",[],[["claude-opus-5-5-medium","Claude Opus 5.5 Medium",1000000,128000],["claude-opus-5-5-low","Claude Opus 5.5 Low",1000000,128000],["claude-opus-5-5-high","Claude Opus 5.5 High",1000000,128000],["claude-opus-5-5-xhigh","Claude Opus 5.5 XHigh",1000000,128000],["claude-opus-5-5-max","Claude Opus 5.5 Max",1000000,128000],["claude-opus-5-5-low-fast","Claude Opus 5.5 Low Fast",1000000,128000],["claude-opus-5-5-medium-fast","Claude Opus 5.5 Medium Fast",1000000,128000],["claude-opus-5-5-high-fast","Claude Opus 5.5 High Fast",1000000,128000],["claude-opus-5-5-xhigh-fast","Claude Opus 5.5 XHigh Fast",1000000,128000],["claude-opus-5-5-max-fast","Claude Opus 5.5 Max Fast",1000000,128000]]],
  ["gpt-6-astra","GPT-6 Astra",[],[["gpt-6-astra-medium","GPT-6 Astra Medium Thinking",1000000,128000],["gpt-6-astra-low","GPT-6 Astra Low Thinking",1000000,128000],["gpt-6-astra-high","GPT-6 Astra High Thinking",1000000,128000],["gpt-6-astra-xhigh","GPT-6 Astra XHigh Thinking",1000000,128000],["gpt-6-astra-max","GPT-6 Astra Max Thinking",1000000,128000],["gpt-6-astra-low-priority","GPT-6 Astra Low Thinking Fast",1000000,128000],["gpt-6-astra-medium-priority","GPT-6 Astra Medium Thinking Fast",1000000,128000],["gpt-6-astra-high-priority","GPT-6 Astra High Thinking Fast",1000000,128000],["gpt-6-astra-xhigh-priority","GPT-6 Astra XHigh Thinking Fast",1000000,128000],["gpt-6-astra-max-priority","GPT-6 Astra Max Thinking Fast",1000000,128000]]],
  ["gpt-6-sol","GPT-6 Sol",[],[["gpt-6-sol-medium","GPT-6 Sol Medium Thinking",1000000,128000],["gpt-6-sol-none","GPT-6 Sol No Thinking",1000000,128000],["gpt-6-sol-low","GPT-6 Sol Low Thinking",1000000,128000],["gpt-6-sol-high","GPT-6 Sol High Thinking",1000000,128000],["gpt-6-sol-xhigh","GPT-6 Sol XHigh Thinking",1000000,128000],["gpt-6-sol-max","GPT-6 Sol Max Thinking",1000000,128000],["gpt-6-sol-none-priority","GPT-6 Sol No Thinking Fast",1000000,128000],["gpt-6-sol-low-priority","GPT-6 Sol Low Thinking Fast",1000000,128000],["gpt-6-sol-medium-priority","GPT-6 Sol Medium Thinking Fast",1000000,128000],["gpt-6-sol-high-priority","GPT-6 Sol High Thinking Fast",1000000,128000],["gpt-6-sol-xhigh-priority","GPT-6 Sol XHigh Thinking Fast",1000000,128000],["gpt-6-sol-max-priority","GPT-6 Sol Max Thinking Fast",1000000,128000]]],
  ["gpt-6-luna","GPT-6 Luna",[],[["gpt-6-luna-medium","GPT-6 Luna Medium Thinking",1000000,128000],["gpt-6-luna-none","GPT-6 Luna No Thinking",1000000,128000],["gpt-6-luna-low","GPT-6 Luna Low Thinking",1000000,128000],["gpt-6-luna-high","GPT-6 Luna High Thinking",1000000,128000],["gpt-6-luna-xhigh","GPT-6 Luna XHigh Thinking",1000000,128000],["gpt-6-luna-max","GPT-6 Luna Max Thinking",1000000,128000],["gpt-6-luna-none-priority","GPT-6 Luna No Thinking Fast",1000000,128000],["gpt-6-luna-low-priority","GPT-6 Luna Low Thinking Fast",1000000,128000],["gpt-6-luna-medium-priority","GPT-6 Luna Medium Thinking Fast",1000000,128000],["gpt-6-luna-high-priority","GPT-6 Luna High Thinking Fast",1000000,128000],["gpt-6-luna-xhigh-priority","GPT-6 Luna XHigh Thinking Fast",1000000,128000],["gpt-6-luna-max-priority","GPT-6 Luna Max Thinking Fast",1000000,128000]]],
  ["gemini-4-argon","Gemini 4 Argon",[],[["gemini-4-argon-medium","Gemini 4 Argon Medium",1048576,1000000],["gemini-4-argon-low","Gemini 4 Argon Low",1048576,1000000],["gemini-4-argon-high","Gemini 4 Argon High",1048576,1000000]]],
  ["kimi-k3","Kimi K3",[],[["kimi-k3-high","Kimi K3 High",1048576,131072],["kimi-k3-low","Kimi K3 Low",1048576,131072],["kimi-k3-max","Kimi K3 Max",1048576,131072]]],
  ["glm-5.2","GLM-5.2",[],[["glm-5-2","GLM-5.2 High",200000,128000],["glm-5-2-max","GLM-5.2 Max",200000,128000],["glm-5-2-1m","GLM-5.2 High 1M",1000000,128000],["glm-5-2-max-1m","GLM-5.2 Max 1M",1000000,128000],["glm-5-2-none","GLM-5.2 No Thinking",200000,128000],["glm-5-2-none-1m","GLM-5.2 No Thinking 1M",1000000,128000]]],
  ["glm-5-3","GLM-5.3",[],[["glm-5-3-low","GLM-5.3 Low",1048576,128000],["glm-5-3-high","GLM-5.3 High",1048576,128000],["glm-5-3-max","GLM-5.3 Max",1048576,128000]]],
  ["claude-sonnet-5-5","Claude Sonnet 5.5",[],[["claude-sonnet-5-5-medium","Claude Sonnet 5.5 Medium",1000000,128000],["claude-sonnet-5-5-low","Claude Sonnet 5.5 Low",1000000,128000],["claude-sonnet-5-5-high","Claude Sonnet 5.5 High",1000000,128000],["claude-sonnet-5-5-xhigh","Claude Sonnet 5.5 XHigh",1000000,128000],["claude-sonnet-5-5-max","Claude Sonnet 5.5 Max",1000000,128000]]],
  ["gemini-3-8-flash","Gemini 3.8 Flash",["gemini"],[["gemini-3-8-flash-medium","Gemini 3.8 Flash Medium",1048576,65535],["gemini-3-8-flash-low","Gemini 3.8 Flash Low",1048576,65535],["gemini-3-8-flash-high","Gemini 3.8 Flash High",1048576,65535]]],
  ["claude-opus-4.7","Claude Opus 4.7",[],[["claude-opus-4-7-medium","Claude Opus 4.7 Medium",1000000,128000],["claude-opus-4-7-low","Claude Opus 4.7 Low",1000000,128000],["claude-opus-4-7-high","Claude Opus 4.7 High",1000000,128000],["claude-opus-4-7-xhigh","Claude Opus 4.7 XHigh",1000000,128000],["claude-opus-4-7-max","Claude Opus 4.7 Max",1000000,128000]]],
  ["claude-opus-4.8","Claude Opus 4.8",[],[["claude-opus-4-8-medium","Claude Opus 4.8 Medium",1000000,128000],["claude-opus-4-8-low","Claude Opus 4.8 Low",1000000,128000],["claude-opus-4-8-high","Claude Opus 4.8 High",1000000,128000],["claude-opus-4-8-xhigh","Claude Opus 4.8 XHigh",1000000,128000],["claude-opus-4-8-max","Claude Opus 4.8 Max",1000000,128000],["claude-opus-4-8-low-fast","Claude Opus 4.8 Low Fast",1000000,128000],["claude-opus-4-8-medium-fast","Claude Opus 4.8 Medium Fast",1000000,128000],["claude-opus-4-8-high-fast","Claude Opus 4.8 High Fast",1000000,128000],["claude-opus-4-8-xhigh-fast","Claude Opus 4.8 XHigh Fast",1000000,128000],["claude-opus-4-8-max-fast","Claude Opus 4.8 Max Fast",1000000,128000]]],
  ["claude-opus-5","Claude Opus 5",["opus"],[["claude-opus-5-medium","Claude Opus 5 Medium",1000000,128000],["claude-opus-5-low","Claude Opus 5 Low",1000000,128000],["claude-opus-5-high","Claude Opus 5 High",1000000,128000],["claude-opus-5-xhigh","Claude Opus 5 XHigh",1000000,128000],["claude-opus-5-max","Claude Opus 5 Max",1000000,128000],["claude-opus-5-low-fast","Claude Opus 5 Low Fast",1000000,128000],["claude-opus-5-medium-fast","Claude Opus 5 Medium Fast",1000000,128000],["claude-opus-5-high-fast","Claude Opus 5 High Fast",1000000,128000],["claude-opus-5-xhigh-fast","Claude Opus 5 XHigh Fast",1000000,128000],["claude-opus-5-max-fast","Claude Opus 5 Max Fast",1000000,128000]]],
  ["claude-5-fable","Claude Fable 5",[],[["claude-5-fable-low","Claude Fable 5 Low",1000000,128000],["claude-5-fable-medium","Claude Fable 5 Medium",1000000,128000],["claude-5-fable-high","Claude Fable 5 High",1000000,128000],["claude-5-fable-xhigh","Claude Fable 5 XHigh",1000000,128000],["claude-5-fable-max","Claude Fable 5 Max",1000000,128000]]],
  ["claude-sonnet-5","Claude Sonnet 5",["claude","sonnet"],[["claude-sonnet-5-low","Claude Sonnet 5 Low",1000000,128000],["claude-sonnet-5-medium","Claude Sonnet 5 Medium",1000000,128000],["claude-sonnet-5-high","Claude Sonnet 5 High",1000000,128000],["claude-sonnet-5-xhigh","Claude Sonnet 5 XHigh",1000000,128000],["claude-sonnet-5-max","Claude Sonnet 5 Max",1000000,128000]]],
  ["claude-haiku-5-5","Claude Haiku 5.5",[],[["claude-haiku-5-5-low","Claude Haiku 5.5 Low",1000000,128000],["claude-haiku-5-5-medium","Claude Haiku 5.5 Medium",1000000,128000],["claude-haiku-5-5-high","Claude Haiku 5.5 High",1000000,128000],["claude-haiku-5-5-xhigh","Claude Haiku 5.5 XHigh",1000000,128000],["claude-haiku-5-5-max","Claude Haiku 5.5 Max",1000000,128000]]],
  ["gemini-3.5-flash","Gemini 3.5 Flash",[],[["gemini-3-5-flash-minimal","Gemini 3.5 Flash Minimal",1048576,65535],["gemini-3-5-flash-low","Gemini 3.5 Flash Low",1048576,65535],["gemini-3-5-flash-medium","Gemini 3.5 Flash Medium",1048576,65535],["gemini-3-5-flash-high","Gemini 3.5 Flash High",1048576,65535]]],
  ["gemini-3.6-flash","Gemini 3.6 Flash",[],[["gemini-3-6-flash-minimal","Gemini 3.6 Flash Minimal",1048576,65535],["gemini-3-6-flash-low","Gemini 3.6 Flash Low",1048576,65535],["gemini-3-6-flash-medium","Gemini 3.6 Flash Medium",1048576,65535],["gemini-3-6-flash-high","Gemini 3.6 Flash High",1048576,65535]]],
  ["gemini-3-7-flash","Gemini 3.7 Flash",[],[["gemini-3-7-flash-low","Gemini 3.7 Flash Low",1048576,65535],["gemini-3-7-flash-medium","Gemini 3.7 Flash Medium",1048576,65535],["gemini-3-7-flash-high","Gemini 3.7 Flash High",1048576,65535]]],
  ["gpt-5.6-sol","GPT-5.6 Sol",[],[["gpt-5-6-sol-none","GPT-5.6 Sol No Thinking",1000000,128000],["gpt-5-6-sol-low","GPT-5.6 Sol Low Thinking",1000000,128000],["gpt-5-6-sol-medium","GPT-5.6 Sol Medium Thinking",1000000,128000],["gpt-5-6-sol-high","GPT-5.6 Sol High Thinking",1000000,128000],["gpt-5-6-sol-xhigh","GPT-5.6 Sol XHigh Thinking",1000000,128000],["gpt-5-6-sol-max","GPT-5.6 Sol Max Thinking",1000000,128000],["gpt-5-6-sol-none-priority","GPT-5.6 Sol No Thinking Fast",1000000,128000],["gpt-5-6-sol-low-priority","GPT-5.6 Sol Low Thinking Fast",1000000,128000],["gpt-5-6-sol-medium-priority","GPT-5.6 Sol Medium Thinking Fast",1000000,128000],["gpt-5-6-sol-high-priority","GPT-5.6 Sol High Thinking Fast",1000000,128000],["gpt-5-6-sol-xhigh-priority","GPT-5.6 Sol XHigh Thinking Fast",1000000,128000],["gpt-5-6-sol-max-priority","GPT-5.6 Sol Max Thinking Fast",1000000,128000]]],
  ["gpt-5.6-terra","GPT-5.6 Terra",[],[["gpt-5-6-terra-none","GPT-5.6 Terra No Thinking",1000000,128000],["gpt-5-6-terra-low","GPT-5.6 Terra Low Thinking",1000000,128000],["gpt-5-6-terra-medium","GPT-5.6 Terra Medium Thinking",1000000,128000],["gpt-5-6-terra-high","GPT-5.6 Terra High Thinking",1000000,128000],["gpt-5-6-terra-xhigh","GPT-5.6 Terra XHigh Thinking",1000000,128000],["gpt-5-6-terra-max","GPT-5.6 Terra Max Thinking",1000000,128000],["gpt-5-6-terra-none-priority","GPT-5.6 Terra No Thinking Fast",1000000,128000],["gpt-5-6-terra-low-priority","GPT-5.6 Terra Low Thinking Fast",1000000,128000],["gpt-5-6-terra-medium-priority","GPT-5.6 Terra Medium Thinking Fast",1000000,128000],["gpt-5-6-terra-high-priority","GPT-5.6 Terra High Thinking Fast",1000000,128000],["gpt-5-6-terra-xhigh-priority","GPT-5.6 Terra XHigh Thinking Fast",1000000,128000],["gpt-5-6-terra-max-priority","GPT-5.6 Terra Max Thinking Fast",1000000,128000]]],
  ["gpt-5.6-luna","GPT-5.6 Luna",[],[["gpt-5-6-luna-none","GPT-5.6 Luna No Thinking",1000000,128000],["gpt-5-6-luna-low","GPT-5.6 Luna Low Thinking",1000000,128000],["gpt-5-6-luna-medium","GPT-5.6 Luna Medium Thinking",1000000,128000],["gpt-5-6-luna-high","GPT-5.6 Luna High Thinking",1000000,128000],["gpt-5-6-luna-xhigh","GPT-5.6 Luna XHigh Thinking",1000000,128000],["gpt-5-6-luna-max","GPT-5.6 Luna Max Thinking",1000000,128000],["gpt-5-6-luna-none-priority","GPT-5.6 Luna No Thinking Fast",1000000,128000],["gpt-5-6-luna-low-priority","GPT-5.6 Luna Low Thinking Fast",1000000,128000],["gpt-5-6-luna-medium-priority","GPT-5.6 Luna Medium Thinking Fast",1000000,128000],["gpt-5-6-luna-high-priority","GPT-5.6 Luna High Thinking Fast",1000000,128000],["gpt-5-6-luna-xhigh-priority","GPT-5.6 Luna XHigh Thinking Fast",1000000,128000],["gpt-5-6-luna-max-priority","GPT-5.6 Luna Max Thinking Fast",1000000,128000]]],
  ["gpt-6-1-sol","GPT-6.1 Sol",[],[["gpt-6-1-sol-low","GPT-6.1 Sol Low Thinking",1000000,128000],["gpt-6-1-sol-medium","GPT-6.1 Sol Medium Thinking",1000000,128000],["gpt-6-1-sol-high","GPT-6.1 Sol High Thinking",1000000,128000],["gpt-6-1-sol-xhigh","GPT-6.1 Sol XHigh Thinking",1000000,128000],["gpt-6-1-sol-max","GPT-6.1 Sol Max Thinking",1000000,128000],["gpt-6-1-sol-low-priority","GPT-6.1 Sol Low Thinking Fast",1000000,128000],["gpt-6-1-sol-medium-priority","GPT-6.1 Sol Medium Thinking Fast",1000000,128000],["gpt-6-1-sol-high-priority","GPT-6.1 Sol High Thinking Fast",1000000,128000],["gpt-6-1-sol-xhigh-priority","GPT-6.1 Sol XHigh Thinking Fast",1000000,128000],["gpt-6-1-sol-max-priority","GPT-6.1 Sol Max Thinking Fast",1000000,128000]]],
  ["gpt-6-1-terra","GPT-6.1 Terra",[],[["gpt-6-1-terra-low","GPT-6.1 Terra Low Thinking",1000000,128000],["gpt-6-1-terra-medium","GPT-6.1 Terra Medium Thinking",1000000,128000],["gpt-6-1-terra-high","GPT-6.1 Terra High Thinking",1000000,128000],["gpt-6-1-terra-xhigh","GPT-6.1 Terra XHigh Thinking",1000000,128000],["gpt-6-1-terra-max","GPT-6.1 Terra Max Thinking",1000000,128000],["gpt-6-1-terra-low-priority","GPT-6.1 Terra Low Thinking Fast",1000000,128000],["gpt-6-1-terra-medium-priority","GPT-6.1 Terra Medium Thinking Fast",1000000,128000],["gpt-6-1-terra-high-priority","GPT-6.1 Terra High Thinking Fast",1000000,128000],["gpt-6-1-terra-xhigh-priority","GPT-6.1 Terra XHigh Thinking Fast",1000000,128000],["gpt-6-1-terra-max-priority","GPT-6.1 Terra Max Thinking Fast",1000000,128000]]],
  ["grok-4-6","Grok 4.6",[],[["grok-4-6-low","Grok 4.6 Low",500000,100000],["grok-4-6-medium","Grok 4.6 Medium",500000,100000],["grok-4-6-high","Grok 4.6 High",500000,100000],["grok-4-6-xhigh","Grok 4.6 XHigh",500000,100000]]],
  ["grok-4-7","Grok 4.7",[],[["grok-4-7-low","Grok 4.7 Low",500000,100000],["grok-4-7-medium","Grok 4.7 Medium",500000,100000],["grok-4-7-high","Grok 4.7 High",500000,100000],["grok-4-7-xhigh","Grok 4.7 XHigh",500000,100000]]],
  ["muse-wonder-1-0","Muse Wonder",[],[["muse-wonder-1-0-minimal","Muse Wonder Minimal",1048576,131072],["muse-wonder-1-0-low","Muse Wonder Low",1048576,131072],["muse-wonder-1-0-medium","Muse Wonder Medium",1048576,131072],["muse-wonder-1-0-high","Muse Wonder High",1048576,131072],["muse-wonder-1-0-xhigh","Muse Wonder XHigh",1048576,131072],["muse-wonder-1-0-max","Muse Wonder Max",1048576,131072]]],
  ["nemotron-3-5-super","Nemotron 3.5 Super",[],[["nemotron-3-5-super-none","Nemotron 3.5 Super None",1048576,65536],["nemotron-3-5-super-medium","Nemotron 3.5 Super Medium",1048576,65536],["nemotron-3-5-super-high","Nemotron 3.5 Super High",1048576,65536]]],
  ["glm-5-3-flash","GLM-5.3 Flash",[],[["glm-5-3-flash-low","GLM-5.3 Flash Low",1000000,131072],["glm-5-3-flash-high","GLM-5.3 Flash High",1000000,131072],["glm-5-3-flash-max","GLM-5.3 Flash Max",1000000,131072]]],
  ["deepseek-v4-flash","DeepSeek V4 Flash",[],[["deepseek-v4-flash-high","DeepSeek V4 Flash High",1048576,384000],["deepseek-v4-flash-max","DeepSeek V4 Flash Max",1048576,384000]]],
  ["deepseek-v4-1-flash-1017","DeepSeek V4.1 Flash",[],[["deepseek-v4-1-flash-1017-none","DeepSeek V4.1 Flash None",1048576,384000],["deepseek-v4-1-flash-1017-low","DeepSeek V4.1 Flash Low",1048576,384000],["deepseek-v4-1-flash-1017-high","DeepSeek V4.1 Flash High",1048576,384000],["deepseek-v4-1-flash-1017-max","DeepSeek V4.1 Flash Max",1048576,384000]]],
  ["swe-1.7","SWE-1.7",[],[["swe-1-7","SWE-1.7 Max",262000,128000],["swe-1-7-medium","SWE-1.7 Medium",262000,128000]]],
  ["claude-opus-4.6","Claude Opus 4.6",[],[["claude-opus-4-6","Claude Opus 4.6",200000,128000],["claude-opus-4-6-thinking","Claude Opus 4.6 Thinking",200000,128000],["claude-opus-4-6-1m","Claude Opus 4.6 1M",1000000,128000],["claude-opus-4-6-thinking-1m","Claude Opus 4.6 Thinking 1M",1000000,128000]]],
  ["gpt-5.4","GPT-5.4",[],[["gpt-5-4-none","GPT-5.4 No Thinking",272000,128000],["gpt-5-4-low","GPT-5.4 Low Thinking",272000,128000],["gpt-5-4-medium","GPT-5.4 Medium Thinking",272000,128000],["gpt-5-4-high","GPT-5.4 High Thinking",272000,128000],["gpt-5-4-xhigh","GPT-5.4 XHigh Thinking",272000,128000],["gpt-5-4-none-priority","GPT-5.4 No Thinking Fast",272000,128000],["gpt-5-4-low-priority","GPT-5.4 Low Thinking Fast",272000,128000],["gpt-5-4-medium-priority","GPT-5.4 Medium Thinking Fast",272000,128000],["gpt-5-4-high-priority","GPT-5.4 High Thinking Fast",272000,128000],["gpt-5-4-xhigh-priority","GPT-5.4 XHigh Thinking Fast",272000,128000]]],
  ["gpt-5.5","GPT-5.5",["gpt"],[["gpt-5-5-none","GPT-5.5 No Thinking",272000,128000],["gpt-5-5-low","GPT-5.5 Low Thinking",272000,128000],["gpt-5-5-medium","GPT-5.5 Medium Thinking",272000,128000],["gpt-5-5-high","GPT-5.5 High Thinking",272000,128000],["gpt-5-5-xhigh","GPT-5.5 XHigh Thinking",272000,128000],["gpt-5-5-none-priority","GPT-5.5 No Thinking Fast",272000,128000],["gpt-5-5-low-priority","GPT-5.5 Low Thinking Fast",272000,128000],["gpt-5-5-medium-priority","GPT-5.5 Medium Thinking Fast",272000,128000],["gpt-5-5-high-priority","GPT-5.5 High Thinking Fast",272000,128000],["gpt-5-5-xhigh-priority","GPT-5.5 XHigh Thinking Fast",272000,128000]]],
  ["gpt-5.4-mini","GPT-5.4 Mini",[],[["gpt-5-4-mini-low","GPT-5.4 Mini Low Thinking",400000,128000],["gpt-5-4-mini-medium","GPT-5.4 Mini Medium Thinking",400000,128000],["gpt-5-4-mini-high","GPT-5.4 Mini High Thinking",400000,128000],["gpt-5-4-mini-xhigh","GPT-5.4 Mini XHigh Thinking",400000,128000]]],
  ["claude-sonnet-4.6","Claude Sonnet 4.6",[],[["claude-sonnet-4-6","Claude Sonnet 4.6",200000,128000],["claude-sonnet-4-6-thinking","Claude Sonnet 4.6 Thinking",200000,128000],["claude-sonnet-4-6-1m","Claude Sonnet 4.6 1M",1000000,128000],["claude-sonnet-4-6-thinking-1m","Claude Sonnet 4.6 Thinking 1M",1000000,128000]]],
  ["kimi-k2.6","Kimi K2.6",[],[["kimi-k2-6","Kimi K2.6",262144,8192]]],
  ["kimi-k2.7","Kimi K2.7",[],[["kimi-k2-7","Kimi K2.7",262144,16000]]],
  ["nemotron-3-ultra","Nemotron 3 Ultra",[],[["nemotron-3-ultra-none","Nemotron 3 Ultra None",1000000,32768],["nemotron-3-ultra-medium","Nemotron 3 Ultra Medium",1000000,32768],["nemotron-3-ultra-high","Nemotron 3 Ultra High",1000000,32768]]],
  ["swe-1.6","SWE-1.6",[],[["swe-1-6","SWE-1.6",200000,128000]]],
  ["deepseek-v4-pro","DeepSeek V4 Pro",[],[["deepseek-v4-pro-high","DeepSeek V4 Pro High",1048576,384000],["deepseek-v4-pro-max","DeepSeek V4 Pro Max",1048576,384000]]],
  ["swe-1.7-lightning","SWE-1.7 Lightning",[],[["swe-1-7-lightning","SWE-1.7 Lightning Max",202752,96000],["swe-1-7-lightning-medium","SWE-1.7 Lightning Medium",202752,96000]]],
  ["inkling","Inkling",[],[["inkling-none","Inkling None",1048576,131072],["inkling-low","Inkling Low",1048576,131072],["inkling-medium","Inkling Medium",1048576,131072],["inkling-high","Inkling High",1048576,131072],["inkling-xhigh","Inkling X-High",1048576,131072],["inkling-max","Inkling Max",1048576,131072]]],
  ["grok-4.5","Grok 4.5",[],[["grok-4-5-low","Grok 4.5 Low",500000,100000],["grok-4-5-medium","Grok 4.5 Medium",500000,100000],["grok-4-5-high","Grok 4.5 High",500000,100000]]],
  ["gpt-5.2","GPT-5.2",[],[["MODEL_GPT_5_2_LOW","GPT-5.2 Low Thinking",384000,128000],["MODEL_GPT_5_2_MEDIUM","GPT-5.2 Medium Thinking",384000,128000],["MODEL_GPT_5_2_NONE","GPT-5.2 No Thinking",384000,128000],["MODEL_GPT_5_2_HIGH","GPT-5.2 High Thinking",384000,128000],["MODEL_GPT_5_2_XHIGH","GPT-5.2 XHigh Thinking",384000,128000]]],
  ["claude-opus-4.5","Claude Opus 4.5",[],[["MODEL_CLAUDE_4_5_OPUS","Claude Opus 4.5",200000,64000],["MODEL_CLAUDE_4_5_OPUS_THINKING","Claude Opus 4.5 Thinking",200000,64000]]],
  ["Claude Haiku 4.5","Claude Haiku 4.5",[],[["MODEL_PRIVATE_11","Claude Haiku 4.5",200000,64000]]],
  ["claude-sonnet-4.5","Claude Sonnet 4.5",[],[["MODEL_PRIVATE_2","Claude Sonnet 4.5",200000,64000],["MODEL_PRIVATE_3","Claude Sonnet 4.5 Thinking",200000,64000]]],
  ["GPT-4.1","GPT-4.1",[],[["MODEL_CHAT_GPT_4_1_2025_04_14","GPT-4.1",1047576,32768]]],
  ["gpt-5.1","GPT-5.1",[],[["MODEL_PRIVATE_12","GPT-5.1 No Thinking",272000,128000],["MODEL_PRIVATE_13","GPT-5.1 Low Thinking",272000,128000],["MODEL_PRIVATE_14","GPT-5.1 Medium Thinking",272000,128000],["MODEL_PRIVATE_15","GPT-5.1 High Thinking",272000,128000]]],
  ["gpt-5.3-codex","GPT-5.3-Codex",["codex"],[["gpt-5-3-codex-low","GPT-5.3-Codex Low",400000,128000],["gpt-5-3-codex-medium","GPT-5.3-Codex Medium",400000,128000],["gpt-5-3-codex-high","GPT-5.3-Codex High",400000,128000],["gpt-5-3-codex-xhigh","GPT-5.3-Codex X-High",400000,128000],["gpt-5-3-codex-low-priority","GPT-5.3-Codex Low Fast",400000,128000],["gpt-5-3-codex-medium-priority","GPT-5.3-Codex Medium Fast",400000,128000],["gpt-5-3-codex-high-priority","GPT-5.3-Codex High Fast",400000,128000],["gpt-5-3-codex-xhigh-priority","GPT-5.3-Codex XHigh Fast",400000,128000]]],
  ["swe-1.6-fast","SWE-1.6 Fast",[],[["swe-1-6-fast","SWE-1.6 Fast",200000,128000]]],
  ["gemini-3.1-pro","Gemini 3.1 Pro",[],[["gemini-3-1-pro-low","Gemini 3.1 Pro Low Thinking",1048576,65535],["gemini-3-1-pro-high","Gemini 3.1 Pro High Thinking",1048576,65535]]],
  ["gemini-3.0-flash","Gemini 3 Flash",[],[["MODEL_GOOGLE_GEMINI_3_0_FLASH_MINIMAL","Gemini 3 Flash Minimal",1048576,65535],["MODEL_GOOGLE_GEMINI_3_0_FLASH_LOW","Gemini 3 Flash Low",1048576,65535],["MODEL_GOOGLE_GEMINI_3_0_FLASH_MEDIUM","Gemini 3 Flash Medium",1048576,65535],["MODEL_GOOGLE_GEMINI_3_0_FLASH_HIGH","Gemini 3 Flash High",1048576,65535]]],
]

const familiesOf = (rows) => rows.map(([uid, label, aliases, vs]) => ({ uid, label, aliases, models: vs.map(([id, name, context, output]) => ({ id, name, context, output })) }))

const SNAPSHOT_FAMILIES = familiesOf(SNAPSHOT)

const LEVEL_RANK = ["none", "minimal", "low", "medium", "high", "xhigh", "max"]

// the effort words Devin's variant ids end in (swe-2-high, …_HIGH,
// gpt-6-sol-none), and the level each is
const LEVELS = [["none", "none"], ["xhigh", "xhigh"], ["minimal", "minimal"], ["min", "minimal"], ["low", "low"], ["medium", "medium"], ["high", "high"], ["max", "max"]]

// the words a variant id may end in after its effort, for a quicker run of
// the same model at it (claude-opus-5-5-high-fast)
const TIERS = [["fast", "Fast"], ["priority", "Priority"]]

// levelOf is the effort an id says it runs at, "" when it says none.
function levelOf(id) {
  const low = id.toLowerCase()
  for (const [word, level] of LEVELS) if (low.endsWith("-" + word) || low.endsWith("_" + word)) return level
  return ""
}

// tierOf is the tier an id is in and its effort: claude-opus-5-5-high-fast
// is ["fast", "high"], swe-2-high ["", "high"]; a tier word with no effort
// before it (swe-1-6-fast) is no tier.
function tierOf(id) {
  const low = id.toLowerCase()
  for (const [word] of TIERS)
    for (const sep of ["-", "_"])
      if (low.endsWith(sep + word)) {
        const l = levelOf(low.slice(0, -(sep + word).length))
        if (l) return [word, l]
      }
  return ["", levelOf(id)]
}

const named = (f, id) => f.uid === id || f.aliases.includes(id)

// byLevel is the family's variant at each effort, in the tier, the first
// at each.
function byLevel(f, tier) {
  const out = {}
  for (const m of f.models) {
    const [t, l] = tierOf(m.id)
    if (t === tier && l && m.id !== f.uid && !out[l]) out[l] = m.id
  }
  return out
}

const efforts = (f, tier) => {
  const by = byLevel(f, tier)
  return LEVEL_RANK.filter((l) => by[l])
}

const tiers = (f) => TIERS.map(([w]) => w).filter((t) => Object.keys(byLevel(f, t)).length > 0)

// suffixed is whether an id is another variant's with a word after its
// effort that is no tier: SWE-2's swe-2-medium-lightning, which Devin
// lists at the High cost tier beside the free swe-2-medium (2026-10-15).
function suffixed(id) {
  const i = id.lastIndexOf("-")
  if (i < 0) return false
  const word = id.slice(i + 1).toLowerCase()
  return !TIERS.some(([w]) => w === word) && levelOf(id.slice(0, i)) !== ""
}

// defaultModel is the variant a family's id asks for when no effort is
// asked: its first that isn't suffixed, as the first Devin lists may be a
// paid -lightning one; the first when all are.
function defaultModel(f) {
  return f.models.find((m) => !suffixed(m.id)) ?? f.models[0]
}

// defaultLevel is the effort of the variant the family's id asks for when
// none is asked (defaultModel), medium when that names none.
function defaultLevel(f) {
  if (f.models.length) {
    const [t, l] = tierOf(defaultModel(f).id)
    if (!t && l) return l
  }
  return "medium"
}

// nearest is the one of levels nearest the one asked for, a tie going up.
function nearest(want, levels) {
  const at = LEVEL_RANK.indexOf(want)
  if (at < 0 || !levels.length || levels.includes(want)) return want
  let best = want
  let dist = LEVEL_RANK.length
  for (const l of levels) {
    const i = LEVEL_RANK.indexOf(l)
    const d = Math.abs(i - at)
    if (d < dist || (d === dist && i > at)) [best, dist] = [l, d]
  }
  return best
}

// variantFor is the model to ask the API for: a family's id follows its
// newest model, which the API takes only as one of its variants — the one
// at the effort asked for, or the nearest the family has; with none asked,
// the family's default. A family's fast run is its fast variant at that
// effort. A family the account's list doesn't name (picked from SNAPSHOT's
// list, which OpenCode's config offers) is SNAPSHOT's family, so swe-2
// goes as swe-2-high, never as the bare family id Devin takes as no
// model. Any other id (a variant's own) goes as it is.
function variantFor(families, model, effort) {
  for (const f of families) {
    if (!named(f, model) || !f.models.length) continue
    if (effort) {
      const id = byLevel(f, "")[nearest(effort, efforts(f, ""))]
      if (id) return id
    }
    return defaultModel(f).id
  }
  for (const f of families)
    for (const tier of tiers(f)) {
      if (!model.endsWith("-" + tier) || !named(f, model.slice(0, -(tier.length + 1)))) continue
      const by = byLevel(f, tier)
      const levels = efforts(f, tier)
      return by[nearest(effort || defaultLevel(f), levels)] || by[levels[0]]
    }
  if (families !== SNAPSHOT_FAMILIES && !families.some((f) => f.models.some((m) => m.id === model)))
    return variantFor(SNAPSHOT_FAMILIES, model, effort)
  return model
}

// listed is Devin's list as it is offered: each family one model, with
// the efforts its variants are at (picked as any model's effort is, and
// turned into the variant by variantFor), its fast run likewise, and the
// variants at no effort (glm-5-2-1m); a family's only variant is its id.
// A variant in keep (one the user picked: swe-2-medium) stays, at the one
// effort its id is at, and goes to Devin as it is, as magpie's built-in
// keeps it (devinCollapse).
// Each entry says whether it takes images (image) as images, Devin's word
// for each variant id, gives it: a variant its own, a family (and its fast
// run) what all its variants Devin named say; undefined when Devin said
// nothing of it or its variants disagree. An entry is free (free: true) when
// every variant of Devin's it stands for is in free, the ids Devin says its
// quota doesn't count (parseFree). A family stands for the variants
// variantFor sends it as, those at an effort and its default, not every
// model Devin files under it: Devin gives SWE-2 three -lightning variants
// at the High cost tier (2026-10-15), which no effort of swe-2 is sent as,
// and with them in, swe-2 was no longer free. An entry's price (cost) is
// what Devin lists for the variants it stands for when they all list the
// same (parsePrices); none when they differ or Devin lists none.
function listed(families, keep = [], images = {}, free = new Set(), prices = new Map()) {
  const all = (ids) => ids.length > 0 && ids.every((id) => free.has(id))
  const priced = (ids) => {
    const ps = ids.map((id) => prices.get(id))
    if (!ps.length || !ps[0] || ps.some((p) => JSON.stringify(p) !== JSON.stringify(ps[0]))) return undefined
    return ps[0]
  }
  const own = (f, t) => {
    const ids = Object.values(byLevel(f, t))
    if (!t && f.models.length && !ids.includes(defaultModel(f).id)) ids.push(defaultModel(f).id)
    return ids
  }
  const out = []
  const seen = new Set()
  const add = ({ free, cost, ...m }) => {
    if (seen.has(m.id)) return
    seen.add(m.id)
    out.push({ ...m, ...(free ? { free } : cost ? { cost } : {}) })
  }
  for (const f of families) {
    const context = f.models.find((m) => m.context)?.context ?? 0
    const output = f.models.find((m) => m.output)?.output ?? 0
    const image = familyImages(f, images)
    add({ id: f.uid, name: f.label, context, output, efforts: efforts(f, ""), image, free: all(own(f, "")), cost: priced(own(f, "")) })
    for (const t of tiers(f)) {
      const id = f.uid + "-" + t
      if (families.some((g) => named(g, id))) continue
      add({ id, name: f.label + " " + TIERS.find(([w]) => w === t)[1], context, output, efforts: efforts(f, t), image, free: all(own(f, t)), cost: priced(own(f, t)) })
    }
    if (f.models.length === 1) continue
    for (const m of f.models) {
      if (m.id === f.uid || tierOf(m.id)[1]) continue
      add({ id: m.id, name: m.name, context: m.context || context, output: m.output || output, efforts: [], image: images[m.id], free: free.has(m.id), cost: prices.get(m.id) })
    }
  }
  for (const id of keep) {
    if (seen.has(id)) continue
    const f = families.find((g) => g.models.some((m) => m.id === id))
    const m = f?.models.find((m) => m.id === id)
    const level = tierOf(id)[1]
    if (!m && !level) continue
    add({ id, name: m?.name || id, context: m?.context ?? 0, output: m?.output ?? 0, efforts: level ? [level] : [], image: images[id], free: free.has(id), cost: prices.get(id) })
  }
  return out
}

// familyImages is what a family's variants Devin named all say of images.
function familyImages(f, images) {
  let said
  for (const m of f.models) {
    const v = images[m.id]
    if (typeof v !== "boolean") continue
    if (said !== undefined && said !== v) return undefined
    said = v
  }
  return said
}

// FREE_TIER is the model_cost_tier (ClientModelConfig's 24) of a model the
// account's quota doesn't count: the CLI's picker labels its tiers "Low
// cost", "Med cost", "High cost" and "Free", 1 to 4. On 2026-11-05 Devin
// gave SWE-2's three variants 4 and no other model of its 262 (太陽と向日葵
// on magpie's Discord: with the quota used up, SWE-2 still answered, but
// magpie held the account for it as for every other model).
const FREE_TIER = 4

// parseFree reads the same response for the ids of the models that are
// free: each config's model_uid (22) whose model_cost_tier (24) is
// FREE_TIER. A config that says no tier is not free.
function parseFree(b) {
  const out = new Set()
  for (const f of fields(b)) {
    if (f.num !== 1 || f.wire !== 2) continue
    let uid = ""
    let tier = 0
    for (const g of fields(f.data)) {
      if (g.num === 22 && g.wire === 2) uid = dec.decode(g.data)
      else if (g.num === 24 && g.wire === 0) tier = g.n
    }
    if (uid && tier === FREE_TIER) out.add(uid)
  }
  return out
}

// parseConfigFamilies reads the same response as the families `devin
// models list` makes of it, in its order: each config's label (1), context
// (18), and model_info (23) with its output (13) and family uid (23); the
// family's label is its family_metadata's (30) first field. A config that
// names no family is a family of its own under its label, as the CLI makes
// MODEL_PRIVATE_11 "Claude Haiku 4.5". The aliases are the CLI's own, so
// they are taken from SNAPSHOT's family of the same id.
function parseConfigFamilies(b) {
  const fams = new Map()
  for (const f of fields(b)) {
    if (f.num !== 1 || f.wire !== 2) continue
    let uid = ""
    let name = ""
    let context = 0
    let output = 0
    let fam = ""
    let famLabel = ""
    for (const g of fields(f.data)) {
      if (g.num === 22 && g.wire === 2) uid = dec.decode(g.data)
      else if (g.num === 1 && g.wire === 2) name = dec.decode(g.data)
      else if (g.num === 18 && g.wire === 0) context = g.n
      else if (g.num === 23 && g.wire === 2) {
        for (const h of fields(g.data)) {
          if (h.num === 13 && h.wire === 0) output = h.n
          else if (h.num === 23 && h.wire === 2) fam = dec.decode(h.data)
        }
      } else if (g.num === 30 && g.wire === 2) {
        for (const h of fields(g.data)) if (h.num === 1 && h.wire === 2) famLabel = dec.decode(h.data)
      }
    }
    if (!uid) continue
    const id = fam || famLabel || name || uid
    const low = id.toLowerCase()
    if (low === "adaptive" || low === "fusion") continue
    let e = fams.get(id)
    if (!e) {
      const known = SNAPSHOT.find(([u]) => u === id)
      fams.set(id, (e = { uid: id, label: famLabel || name || id, aliases: known ? known[2] : [], models: [] }))
    }
    e.models.push({ id: uid, name: name || uid, context, output })
  }
  return [...fams.values()]
}

const bare = (id) => String(id).toLowerCase().split("/").pop()

// ---- protobuf, by hand ---------------------------------------------------------------

const enc = new TextEncoder()

const dec = new TextDecoder()

// pb builds a protobuf message field by field.
class PB {
  constructor() {
    this.parts = []
  }
  uvarint(n) {
    const b = []
    n = BigInt(n)
    while (n >= 0x80n) {
      b.push(Number(n & 0x7fn) | 0x80)
      n >>= 7n
    }
    b.push(Number(n))
    this.parts.push(Uint8Array.from(b))
  }
  varint(num, v) {
    this.uvarint((num << 3) | 0)
    this.uvarint(v)
    return this
  }
  bytes(num, v) {
    if (typeof v === "string") v = enc.encode(v)
    else if (v instanceof PB) v = v.done()
    this.uvarint((num << 3) | 2)
    this.uvarint(v.length)
    this.parts.push(v)
    return this
  }
  str(num, v) {
    return this.bytes(num, v)
  }
  double(num, v) {
    this.uvarint((num << 3) | 1)
    const b = new Uint8Array(8)
    new DataView(b.buffer).setFloat64(0, v, true)
    this.parts.push(b)
    return this
  }
  done() {
    const n = this.parts.reduce((s, p) => s + p.length, 0)
    const out = new Uint8Array(n)
    let at = 0
    for (const p of this.parts) {
      out.set(p, at)
      at += p.length
    }
    return out
  }
}

// fields reads a message's fields; a malformed tail is dropped.
function fields(b) {
  const out = []
  let i = 0
  const uvarint = () => {
    let n = 0n
    let shift = 0n
    for (;;) {
      if (i >= b.length) return null
      const c = b[i++]
      n |= BigInt(c & 0x7f) << shift
      if (!(c & 0x80)) return n
      shift += 7n
    }
  }
  while (i < b.length) {
    const key = uvarint()
    if (key === null) break
    const f = { num: Number(key >> 3n), wire: Number(key & 7n), n: 0, data: null }
    if (f.wire === 0) {
      const v = uvarint()
      if (v === null) break
      f.n = Number(v)
    } else if (f.wire === 1) {
      if (i + 8 > b.length) break
      i += 8
    } else if (f.wire === 2) {
      const l = uvarint()
      if (l === null || i + Number(l) > b.length) break
      f.data = b.subarray(i, i + Number(l))
      i += Number(l)
    } else if (f.wire === 5) {
      if (i + 4 > b.length) break
      f.data = b.subarray(i, i + 4)
      i += 4
    } else break
    out.push(f)
  }
  return out
}

// frame wraps a message as the one frame of a Connect stream. A message
// past GZIP_AT goes gzipped (flag 1, with Connect-Content-Encoding: gzip),
// as the devin CLI sends it: Devin's nginx turns away a body past 10 MiB on
// the wire (413). The CLI (3000.11.92) gzips a GetChatMessage of 8,333
// bytes and sends one of 8,083 as it is, and names the encoding only on a
// gzipped request; it sends no Connect-Accept-Encoding.
const GZIP_AT = 8 << 10

function frame(msg) {
  const zip = msg.length > GZIP_AT
  const body = zip ? gzipSync(msg) : msg
  const out = new Uint8Array(5 + body.length)
  out[0] = zip ? 1 : 0
  new DataView(out.buffer).setUint32(1, body.length)
  out.set(body, 5)
  return out
}

// frames reads a Connect stream: each message, or its end with its JSON.
async function* frames(body) {
  let buf = new Uint8Array(0)
  let ended = false
  let seenFrame = false
  const reader = body.getReader()
  try {
    for (;;) {
      while (buf.length >= 5) {
        const n = new DataView(buf.buffer, buf.byteOffset).getUint32(1)
        if (n > 64 << 20) throw new Error("a malformed stream")
        if (buf.length < 5 + n) break
        const flags = buf[0]
        let data = buf.slice(5, 5 + n)
        buf = buf.slice(5 + n)
        if (flags & 1) data = new Uint8Array(gunzipSync(data))
        if (flags & 2) ended = true
        seenFrame = true
        yield { end: !!(flags & 2), data }
      }
      const { value, done } = await reader.read()
      if (done) {
        if (buf.length) throw new Error("unexpected EOF")
        if (!ended) throw new Error(seenFrame ? "unexpected EOF before Connect end frame" : "EOF")
        return
      }
      const next = new Uint8Array(buf.length + value.length)
      next.set(buf)
      next.set(value, buf.length)
      buf = next
    }
  } finally {
    try { await reader.cancel() } catch {}
    reader.releaseLock()
  }
}

// ---- the request ----------------------------------------------------------------------

const USER = 1

const ASSISTANT = 2

const TOOL = 4

// answers a call the conversation never answered
const NO_RESULT = "Tool use was interrupted and did not produce a result."

const textOf = (c) =>
  typeof c === "string" ? c : Array.isArray(c) ? c.filter((p) => p?.type === "text").map((p) => p.text ?? "").join("") : ""

// joinSplitCalls joins an assistant message onto the assistant message
// before it when that one made tool calls: Anthropic takes consecutive
// assistant messages as one turn, and an agent can send a turn's parallel
// calls split over two of them, answered together after (yetone/magpie#1275).
// Answered at the second message, the first calls would be marked
// interrupted and their real results dropped. msgs is left as it is.
function joinSplitCalls(msgs) {
  const out = []
  for (const m of msgs) {
    const prev = out.at(-1)
    if (m?.role === "assistant" && prev?.role === "assistant" && prev.tool_calls?.length) {
      const content = [textOf(prev.content), textOf(m.content)].filter(Boolean).join("\n\n")
      out[out.length - 1] = { ...prev, content, devin_thinking: [...replayThinking(prev, true), ...replayThinking(m, true)], tool_calls: [...prev.tool_calls, ...(m.tool_calls ?? [])] }
      continue
    }
    out.push(m)
  }
  return out
}

// Keep each signed thought as a unit. Never join two signatures or guess a
// signature for plain reasoning text. devin_thinking is the plugin's own
// internal representation; the Messages adapter exposes ordinary thinking
// blocks, so magpie can seal them for a Responses client such as Codex.
function signedThinking(m) {
  const blocks = m.devin_thinking ?? [{ text: m.reasoning_content, signature: m.reasoning_signature, origin: m.reasoning_origin }]
  return blocks.filter((b) => typeof b?.text === "string" && typeof b.signature === "string" && b.signature && typeof b.origin === "string" && b.origin)
}

// Keep original signed blocks first-class; non-Claude clients may carry
// only full reasoning text (upstream 0.1.36). Never invent a signature or
// turn a Responses summary into the model's full reasoning.
function replayThinking(m, unsigned) {
  if (Array.isArray(m.devin_thinking)) return m.devin_thinking.filter((b) =>
    typeof b?.text === "string" && ((typeof b.signature === "string" && b.signature && typeof b.origin === "string" && b.origin) || (unsigned && !b.signature && !b.origin)))
  const signed = signedThinking(m)
  if (signed.length || !unsigned || m.reasoning_signature || m.reasoning_origin) return signed
  for (const text of [m.reasoning_content, m.reasoning]) if (typeof text === "string" && text) return [{ text }]
  return []
}

// effortOf is the effort a request names, as magpie reads it.
function effortOf(s) {
  const e = String(s ?? "").trim().toLowerCase()
  // none and minimal go as given: the family's variant nearest them, as
  // magpie's built-in picks it (devinVariantIn)
  if (["none", "minimal", "low", "medium", "high", "xhigh", "max"].includes(e)) return e
  if (e === "ultra") return "max"
  return ""
}

// argsOf is a call's arguments as JSON.
function argsOf(s) {
  if (s && typeof s === "object") return JSON.stringify(s)
  try {
    const v = JSON.parse(s || "{}")
    return JSON.stringify(v && typeof v === "object" ? v : {})
  } catch {
    return "{}"
  }
}

// toolDescriptions is what each tool says of itself, for the
// instructions.
function toolDescriptions(tools) {
  const said = tools.filter((t) => t.description)
  if (!said.length) return ""
  return "<tool_descriptions>\n" + said.map((t) => `<tool name="${t.name}">\n${t.description.trim()}\n</tool>\n`).join("") + "</tool_descriptions>"
}

const joinNonEmpty = (...s) => s.filter(Boolean).join("\n\n")

// objectRoot is a tool's parameters as a plain object at the root, with no
// anyOf, oneOf or allOf there: Devin's Claude models turn away a request
// offering a tool whose schema has one ("There is an issue with this
// request, please try a different model", magpie#1196; Codex desktop's
// codex_app automation_update has a root oneOf), as Anthropic does behind
// Factory (magpie#646). It folds the schema as magpie's built-in does
// (provider.ObjectRoot): allOf's branches are all merged, properties and
// required alike; of anyOf's and oneOf's object branches the properties are
// merged, a field each of them requires stays required, and the other
// branches go; a branch that is a union itself is folded first, so its
// fields are kept (magpie#1271). Branches may be local $refs. A schema already a plain object
// is returned as it came; the caller's own is never changed.
function objectRoot(ps) {
  return foldRoot(ps, ps, 0)
}

function foldRoot(root, ps, depth) {
  if (!isObj(ps)) return ps
  const has = (k) => Object.hasOwn(ps, k)
  if (ps.type === "object" && !has("anyOf") && !has("oneOf") && !has("allOf")) return ps
  const out = { ...ps }
  const props = { ...(isObj(ps.properties) ? ps.properties : {}) }
  let required = Array.isArray(ps.required) ? [...ps.required] : []
  const ref = (b) => {
    if (!isObj(b)) return null
    if (typeof b.$ref !== "string" || !b.$ref) return b
    for (const k of ["$defs", "definitions"]) {
      const pre = "#/" + k + "/"
      if (b.$ref.startsWith(pre)) {
        const d = root[k]?.[b.$ref.slice(pre.length)]
        return isObj(d) ? d : null
      }
    }
    return null
  }
  for (const b of Array.isArray(ps.allOf) ? ps.allOf : []) {
    const bm = ref(b)
    if (!bm) continue
    if (isObj(bm.properties)) for (const [k, v] of Object.entries(bm.properties)) if (!Object.hasOwn(props, k)) props[k] = v
    if (Array.isArray(bm.required)) required.push(...bm.required)
  }
  delete out.allOf
  const branches = []
  for (const k of ["anyOf", "oneOf"]) {
    for (const b of Array.isArray(ps[k]) ? ps[k] : []) {
      let bm = ref(b)
      if (!bm) continue
      // a branch that is itself a union (zod's discriminated create and
      // update in automation_update) is folded first, not dropped
      if (depth < 8 && ["anyOf", "oneOf", "allOf"].some((u) => Object.hasOwn(bm, u))) bm = foldRoot(root, bm, depth + 1)
      if (bm.type !== "object" && !Object.hasOwn(bm, "properties")) continue
      branches.push(bm)
    }
    delete out[k]
  }
  // a field every branch requires stays required, beside the root's and
  // allOf's own, which no branch can drop; a field the root doesn't define
  // takes each schema the branches give it, as anyOf when they differ
  let common = null
  const from = new Map()
  for (const b of branches) {
    for (const [k, v] of Object.entries(isObj(b.properties) ? b.properties : {})) {
      if (Object.hasOwn(props, k)) continue
      const vs = from.get(k) ?? []
      if (!vs.some((w) => JSON.stringify(w) === JSON.stringify(v))) vs.push(v)
      from.set(k, vs)
    }
    const br = Array.isArray(b.required) ? b.required : []
    common = common === null ? [...br] : common.filter((r) => br.includes(r))
  }
  for (const [k, vs] of from) props[k] = vs.length === 1 ? vs[0] : { anyOf: vs }
  for (const r of common ?? []) if (!required.includes(r)) required.push(r)
  required = [...new Set(required)]
  out.type = "object"
  out.properties = props
  if (required.length) out.required = required
  else delete out.required
  return out
}

const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v)

// geminiSchema is a tool's parameters as Devin's Gemini models take them.
// Devin answers "There is an issue with this request, please try a
// different model" (invalid_argument) to a Gemini model offered a tool
// whose schema, at any depth, has a type that is a list (["string",
// "null"], as zod-to-json-schema writes a nullable field), an array with
// no items, items that are a list or true, or properties or an enum with no
// type (7eleven on Discord, ZCode on gemini-4-argon). Its Claude models
// and swe-2 take all of them, so only a Gemini uid gets this. A list type
// becomes its one type, nullable when it had "null", or anyOf of each;
// such an array's items become {} (a one-schema list, that schema); a
// schema with properties is an object; an enum's type comes from its
// values, and an enum of mixed values goes. The caller's own is never
// changed.
//
// Below the root it also refuses an anyOf beside a type, which is what
// magpie's gateway sends for a Gemini model: it writes the type the
// branches agree on beside an anyOf that had none, so Kimi Code's Read
// (line_offset: anyOf of two integers) and every Optional field came in
// as {type: "integer", anyOf: [...]} and were refused (songyq26,
// plugins#458). A oneOf beside a type, an anyOf at the root and an anyOf
// with no type are taken, and a oneOf with no type beside nullable is
// not, so only an anyOf beside a type is changed: its null branches
// become nullable, one branch left of that type (or of none) is merged
// into the schema, and two or more are sent as a oneOf (into allOf when
// there is a oneOf already).
function geminiSchema(s, depth = 0) {
  if (!isObj(s) || depth > 32) return s
  let out = { ...s }
  const sub = (v) => geminiSchema(v, depth + 1)
  for (const k of ["properties", "patternProperties", "$defs", "definitions", "dependentSchemas"])
    if (isObj(out[k])) out[k] = Object.fromEntries(Object.entries(out[k]).map(([n, v]) => [n, sub(v)]))
  for (const k of ["anyOf", "oneOf", "allOf", "prefixItems"]) if (Array.isArray(out[k])) out[k] = out[k].map(sub)
  for (const k of ["additionalProperties", "not", "if", "then", "else", "contains"]) if (isObj(out[k])) out[k] = sub(out[k])
  if (Array.isArray(out.type)) {
    const types = [...new Set(out.type.filter((t) => typeof t === "string"))]
    const some = types.filter((t) => t !== "null")
    if (some.length < types.length && some.length) out.nullable = true
    if (some.length === 1) out.type = some[0]
    else if (!some.length) out.type = types.length ? "null" : undefined
    else {
      delete out.type
      const branches = some.map((t) => ({ type: t, ...(t === "array" ? { items: {} } : {}) }))
      out.anyOf = Array.isArray(out.anyOf) ? [...out.anyOf, ...branches] : branches
    }
    if (out.type === undefined) delete out.type
  }
  if (depth > 0 && out.type !== undefined && Array.isArray(out.anyOf)) {
    const isNull = (b) => isObj(b) && b.type === "null"
    const some = out.anyOf.filter((b) => !isNull(b))
    if (some.length < out.anyOf.length) out.nullable = true
    delete out.anyOf
    const one = some.length === 1 && isObj(some[0]) ? some[0] : undefined
    if (one && (one.type === undefined || one.type === out.type)) {
      out = { ...one, ...out }
    } else if (some.length) {
      if (!Array.isArray(out.oneOf)) out.oneOf = some
      else out.allOf = [...(Array.isArray(out.allOf) ? out.allOf : []), { oneOf: some }]
    }
  }
  if (out.type === undefined && Array.isArray(out.enum)) {
    const vals = out.enum.filter((v) => v !== null)
    if (vals.length < out.enum.length) out.nullable = true
    const kinds = new Set(vals.map((v) => (Number.isInteger(v) ? "integer" : typeof v)))
    const one = kinds.size === 1 ? [...kinds][0] : kinds.size === 2 && kinds.has("integer") && kinds.has("number") ? "number" : ""
    if (["string", "integer", "number", "boolean"].includes(one)) {
      out.type = one
      out.enum = vals
    } else delete out.enum
  }
  if (out.type === undefined && isObj(out.properties)) out.type = "object"
  if (out.type === "array" || (out.type === undefined && Object.hasOwn(out, "items"))) {
    if (Array.isArray(out.items)) out.items = out.items.length === 1 && isObj(out.items[0]) ? sub(out.items[0]) : {}
    else out.items = isObj(out.items) ? sub(out.items) : {}
    out.type = "array"
  }
  return out
}

const osName = () => (process.platform === "win32" ? "windows" : process.platform)

// metadata is what each request says of the client: the CLI's own (with
// its ide and extension names alone Devin lists one model).
const metadata = (key) =>
  new PB().str(1, "devin-cli").str(2, CLI_VERSION).str(3, key).str(4, "en").str(5, osName()).str(7, CLI_VERSION).str(12, "chisel").str(28, "chisel")

// Devin names a call after its tool and turn (Bash:0#a65b6a5e…), and
// Claude Code takes a tool_use id only of [A-Za-z0-9_-]: it drops a call
// whose id has the ':' or '#', and the turn fails "could not be parsed"
// (yetone/magpie#1304). Such an id goes out as "dv_" and its base64url, and
// comes back to Devin as it was, so its result still answers its call. An
// id that is already safe goes out as it came, unless it begins "dv_".
const SAFE_ID = /^[A-Za-z0-9_-]+$/

const outID = (id) => (SAFE_ID.test(id) && !id.startsWith("dv_") ? id : "dv_" + Buffer.from(id).toString("base64url"))

const inID = (id) => {
  if (typeof id !== "string" || !id.startsWith("dv_") || !SAFE_ID.test(id)) return id
  const raw = Buffer.from(id.slice(3), "base64url").toString()
  return raw && outID(raw) === id ? raw : id
}

// formatText is the structured output a chat's response_format asks for,
// said in words as magpie's built-in says it (format.go's instruction):
// json_schema's schema, or any JSON object for json_object or a schema of
// no shape; "" for text or none.
function formatText(f) {
  if (f?.type === "json_object") return "Respond with a single JSON object and nothing else."
  if (f?.type !== "json_schema") return ""
  const schema = f.json_schema ? f.json_schema.schema : f.schema
  if (schema === undefined || schema === null) return "Respond with a single JSON object and nothing else."
  return "Respond with a single JSON value and nothing else, matching this JSON schema:\n" + JSON.stringify(schema) + "."
}

// inlineImage is an image_url part as Devin takes an image, its bytes and
// type, or null for one that carries no bytes: Devin takes no URL, and
// magpie's built-in sends only an image with its bytes (inlineImages).
function inlineImage(p) {
  if (p?.type !== "image_url") return null
  const u = typeof p.image_url === "string" ? p.image_url : p.image_url?.url ?? ""
  const d = /^data:([^,]*),(.*)$/s.exec(u)
  return d && d[2] ? { data: d[2], type: d[1].replace(/;base64$/, "") || "image/png" } : null
}

// A chat's tool message holds text alone, so magpie's gateway (buildChat's
// seeLater) sends the images a tool returned in the user message after the
// results: each result's text ends saying how many follow (NOTE), and its
// images are headed FROM "<tool> (tool call <id>):]" or FROM
// "tool call <id>:]", ahead of the user's own words and images.
const FROM = "[From the result of "

const NOTE = /(?:\n\n)?\[The tool returned (an image; it|(\d+) images; they) follows? in the next message\.\]$/

// noted is how many images a result's text says follow it, and its text
// without saying so.
function noted(text) {
  const m = NOTE.exec(text)
  if (!m) return { n: 0, text }
  return { n: m[2] ? Number(m[2]) : 1, text: text.slice(0, m.index) }
}

// build is the GetChatMessage request for a chat completion, to the model
// uid.
function build(chat, uid, key) {
  const msgs = []
  let pending = [] // calls the last reply made, not yet answered
  const answer = () => {
    for (const c of pending) msgs.push({ role: TOOL, callID: c.id, text: NO_RESULT })
    pending = []
  }
  const system = []
  // the results just sent, by the call id the chat gave each, for the
  // images that follow them in the user message after
  const results = new Map()
  const resultFor = (text) => {
    if (typeof text !== "string" || !text.startsWith(FROM)) return null
    for (const [id, r] of results) if (r.said.n > r.seen && (text === `${FROM}tool call ${id}:]` || text.endsWith(` (tool call ${id}):]`))) return r
    return null
  }
  // settleResults gives each result just sent its text: without the note
  // that its images follow when every one went back with it, and "(no
  // output)" for none, as the built-in words it
  const settleResults = () => {
    for (const r of results.values()) {
      if (r.said.n > 0 && r.seen === r.said.n) r.msg.text = r.said.text
      r.msg.text ||= "(no output)"
    }
    results.clear()
  }
  for (const m of joinSplitCalls(chat.messages ?? [])) {
    if (m.role === "system" || m.role === "developer") {
      system.push(textOf(m.content))
      continue
    }
    if (m.role !== "tool" && m.role !== "user") settleResults()
    if (m.role === "assistant") {
      const calls = (m.tool_calls ?? []).map((c) => ({ id: inID(c.id), name: c.function?.name, args: argsOf(c.function?.arguments) }))
      const text = typeof m.content === "string" ? m.content : Array.isArray(m.content) ? m.content.filter((p) => p?.type === "text" && p.text).map((p) => p.text).join("\n\n") : ""
      const thinking = replayThinking(m, !claudeModel(uid) && !claudeModel(chat.model))
      if (!text && !calls.length && !thinking.length) continue
      answer()
      // Protobuf's thought/signature/origin fields are singular. An API
      // caller with several signed blocks gets one message per block,
      // retaining their order and attaching text/calls to the last one.
      for (const thought of thinking.slice(0, -1)) msgs.push({ role: ASSISTANT, thinking: thought })
      msgs.push({ role: ASSISTANT, text, calls, thinking: thinking.at(-1) })
      // a copy: answering a call takes it off pending, never off the
      // reply that made it, which goes to Devin with every call it made
      pending = [...calls]
      continue
    }
    if (m.role === "tool") {
      // only a call just made is answered, and only once
      const i = pending.findIndex((c) => c.id === inID(m.tool_call_id))
      if (i >= 0) {
        const images = Array.isArray(m.content) ? m.content.map(inlineImage).filter(Boolean) : []
        const msg = { role: TOOL, callID: pending[i].id, text: textOf(m.content), images }
        msgs.push(msg)
        results.set(m.tool_call_id, { msg, said: noted(msg.text), seen: 0 })
        pending.splice(i, 1)
      }
      continue
    }
    if (m.role !== "user") continue
    const texts = []
    const images = []
    if (typeof m.content === "string") {
      if (m.content) texts.push(m.content)
    } else {
      // the images a tool returned, which a chat's tool message can't
      // hold, go back with the result that returned them, as magpie's
      // built-in sends them (inlineImages): a tool message's images
      // (field 10) and not a user message of their own
      let to = null // the result the images that follow are of, until it has the number it said
      for (const p of m.content ?? []) {
        if (p?.type === "text") {
          to = results.size ? resultFor(p.text) : null
          if (!to && p.text) texts.push(p.text)
        } else if (p?.type === "image_url") {
          const im = inlineImage(p)
          if (to) {
            if (im) to.msg.images.push(im)
            if (++to.seen === to.said.n) to = null
          } else if (im) images.push(im)
        }
      }
    }
    settleResults()
    const text = texts.join("\n\n")
    if (!text && !images.length) continue
    answer()
    msgs.push({ role: USER, text, images })
  }
  settleResults()
  answer()
  // Devin has no field for the answer's format: it is told in words, at
  // the end of the instructions, as magpie's built-in tells it (inSystem)
  const format = formatText(chat.response_format)
  if (format) system.push(format)
  const last = msgs[msgs.length - 1]
  if (!last || (last.role === ASSISTANT && !last.calls.length)) msgs.push({ role: USER, text: "Please proceed with the task." })

  // the instructions go at the head of the first user message: Devin turns
  // away some agents' own in its system field. The tools' descriptions go
  // there too, each tool sent with only a pointer to its own: Devin
  // answers "an internal error occurred" to some agents' tools as they
  // describe themselves, and the same words in a message go through
  let tools = (chat.tools ?? [])
    .filter((t) => (!t?.type || t.type === "function") && t.function?.name)
    .map((t) => ({ name: t.function.name, description: t.function.description ?? "", schema: objectRoot(t.function.parameters) }))
  if (chat.tool_choice === "none") tools = []
  if (/gemini/i.test(uid)) tools = tools.map((t) => ({ ...t, schema: geminiSchema(t.schema) }))
  const instructions = joinNonEmpty(system.join("\n\n"), toolDescriptions(tools))
  if (instructions) {
    let at = msgs.findIndex((m) => m.role === USER)
    if (at < 0) {
      msgs.unshift({ role: USER, text: "" })
      at = 0
    }
    msgs[at].text = joinNonEmpty(instructions, msgs[at].text)
  }
  return encodeRequest(msgs, tools, { max: chat.max_completion_tokens || chat.max_tokens, temperature: chat.temperature, top_p: chat.top_p }, uid, key)
}

// encodeRequest is the GetChatMessage request of msgs, with tools offered
// and the sampling asked, to the model uid. Chat and Messages share it.
function encodeRequest(msgs, tools, chat, uid, key) {
  const out = new PB().bytes(1, metadata(key))
  for (const m of msgs) out.bytes(3, encodeMsg(m))
  out.varint(7, 5)
  const max = chat.max || 128000 // the server holds it to the model's own
  // Devin answers "an internal error occurred" to a temperature or top_p of
  // exactly 0 (on every model: its Claude ones and swe-2), where 1e-6 goes
  // through; a 0 is sent as the smallest step above it, as near greedy
  const above0 = (v) => (v === 0 ? 1e-6 : v)
  const temp = above0(typeof chat.temperature === "number" ? chat.temperature : 1)
  const topP = above0(typeof chat.top_p === "number" ? chat.top_p : 0.95)
  out.bytes(8, new PB().varint(1, 1).varint(2, max).varint(3, 400).double(5, temp).varint(7, 40).double(8, topP))

  // the caller's tools, and any the conversation used that it no longer
  // offers
  const offered = new Set()
  const tool = (name, desc, schema) => {
    if (!schema || typeof schema !== "object") schema = { type: "object", properties: {} }
    offered.add(name)
    out.bytes(10, new PB().str(1, name).str(2, desc || name).bytes(3, JSON.stringify(schema)))
  }
  for (const t of tools) tool(t.name, t.description ? `Described under <tool name="${t.name}"> in <tool_descriptions>, in the instructions.` : "", t.schema)
  for (const m of msgs) for (const c of m.calls ?? []) if (!offered.has(c.name)) tool(c.name, "Tool")
  return out.str(21, uid).done()
}

function encodeMsg(m) {
  const b = new PB().str(1, randomUUID()).varint(2, m.role)
  if (m.text) b.str(3, m.text)
  for (const c of m.calls ?? []) b.bytes(6, new PB().str(1, c.id ?? "").str(2, c.name ?? "").bytes(3, c.args))
  if (m.callID) b.str(7, m.callID)
  // prompt_cache_options {type: EPHEMERAL}: where the client put
  // cache_control, as the Devin CLI 3000.11.234 marks its own prompts
  if (m.cache) b.bytes(8, new PB().varint(1, 1))
  for (const p of m.images ?? []) b.bytes(10, new PB().str(1, p.data).str(2, p.type))
  if (m.thinking) {
    b.str(11, m.thinking.text)
    if (m.thinking.signature) b.str(12, m.thinking.signature).str(18, m.thinking.origin)
  }
  return b.done()
}

// ---- the reply -----------------------------------------------------------------------

// statusText is a status as magpie's built-in words an error that says
// nothing (Go's http.StatusText).
const statusText = (s) =>
  ({ 413: "Request Entity Too Large", 414: "Request URI Too Long", 416: "Requested Range Not Satisfiable", 418: "I'm a teapot", 509: "" })[s] ?? STATUS_CODES[s] ?? ""

// failure is the status and message for a Connect error: {"code",
// "message"}, or at a stream's end {"error": {"code", "message"}}.
function failure(status, text) {
  let msg = String(text ?? "").trim()
  let code = ""
  try {
    const e = JSON.parse(text)
    if (e?.error && typeof e.error === "object") [code, msg] = [e.error.code ?? "", e.error.message ?? ""]
    else if (e?.code) [code, msg] = [e.code, e.message ?? ""]
    msg ||= code
  } catch {}
  msg ||= statusText(status) || `HTTP ${status}`
  const low = msg.toLowerCase()
  if (code === "unauthenticated") return { status: 401, message: msg + " — sign in to Devin again" }
  if (code === "permission_denied") return { status: 403, message: msg }
  if (code === "resource_exhausted" || low.includes("quota") || low.includes("rate limit")) return { status: 429, message: "usage limit reached: " + msg }
  // Devin turns away some system prompts outright; sent again, the same
  // one is turned away again
  if (low.includes("content policy")) return { status: 400, message: msg }
  if (low.includes("too long") || low.includes("context length") || low.includes("too many tokens"))
    return { status: 400, message: "input is too long for the model's context: " + msg }
  if (code === "invalid_argument") return { status: 400, message: msg }
  if (code === "unavailable") return { status: 503, message: msg }
  if (code) return { status: 502, message: msg }
  return { status, message: msg }
}

// events turns the reply's frames into chat completion pieces: text,
// reasoning, each tool call opened with its id and name, its arguments in
// pieces after, then the finish with the usage.
async function* events(it, { allowEmptyLength = false } = {}) {
  let tools = -1
  let stop = 0
  let said = 0
  const usage = { input: 0, output: 0, cacheWrite: 0, cacheRead: 0 }
  let thought = { text: "", signature: "", origin: "" }
  let signed = false
  const endThought = () => {
    const value = thought.signature ? { signed: thought } : null
    if (value) signed = true
    thought = { text: "", signature: "", origin: "" }
    return value
  }
  for (;;) {
    let r
    try {
      r = await it.next()
    } catch (e) {
      yield { error: { status: 502, message: "the reply broke off: " + e.message } }
      return
    }
    if (r.done) break
    const f = r.value
    if (f.end) {
      const e = failure(200, dec.decode(f.data))
      if (e.status >= 300) {
        yield { error: e }
        return
      }
      break
    }
    for (const x of fields(f.data)) {
      if (x.num === 3 && x.wire === 2 && x.data.length) {
        // SWE's signature can follow visible text. Keep the preceding
        // thought until its signature arrives; Claude signs before text.
        const prior = thought.signature ? endThought() : null
        if (prior) yield prior
        said += x.data.length
        yield { text: dec.decode(x.data) }
      } else if (x.num === 9 && x.wire === 2 && x.data.length) {
        if (thought.signature) {
          const prior = endThought()
          if (prior) yield prior
        }
        said += x.data.length
        const text = dec.decode(x.data)
        thought.text += text
        yield { reasoning: text }
      } else if (x.num === 10 && x.wire === 2 && x.data.length) {
        thought.signature += dec.decode(x.data)
      } else if (x.num === 21 && x.wire === 2 && x.data.length) {
        thought.origin = dec.decode(x.data)
      } else if (x.num === 6 && x.wire === 2) {
        const prior = thought.signature ? endThought() : null
        if (prior) yield prior
        let id = ""
        let name = ""
        let args = ""
        for (const g of fields(x.data)) {
          if (g.num === 1) id = dec.decode(g.data ?? new Uint8Array())
          else if (g.num === 2) name = dec.decode(g.data ?? new Uint8Array())
          else if (g.num === 3) args += dec.decode(g.data ?? new Uint8Array())
        }
        if (name) {
          tools++
          yield { tool: { index: tools, id: id ? outID(id) : "call_" + randomBytes(12).toString("hex"), name } }
        }
        if (args && tools >= 0) yield { args: { index: tools, text: args } }
      } else if (x.num === 5 && x.wire === 0) stop = x.n
      else if (x.num === 7 && x.wire === 2) {
        for (const g of fields(x.data)) {
          if (g.wire !== 0 || !g.n) continue
          if (g.num === 2) usage.input = g.n
          else if (g.num === 3) usage.output = g.n
          else if (g.num === 4) usage.cacheWrite = g.n
          else if (g.num === 5) usage.cacheRead = g.n
        }
      }
    }
  }
  const prior = endThought()
  if (prior) yield prior
  // Claude Code's model-access probe requests exactly one output token.
  // Devin can consume that token without visible text, then explicitly
  // finish at the length limit. That is a valid probe result, not a 502.
  // Keep rejecting unexplained metadata-only replies and ordinary empties.
  const exhaustedProbe = allowEmptyLength && stop === 3 && usage.output === 1
  if (!said && tools < 0 && !signed && !exhaustedProbe) {
    yield { error: { status: 502, message: "an empty reply (Devin returned no text, reasoning or tool call)" } }
    return
  }
  // Local gateway patch: do not fabricate token counts from character length.
  const prompt = usage.input + usage.cacheRead + usage.cacheWrite
  yield {
    stop: tools >= 0 || stop === 10 ? "tool_calls" : stop === 3 ? "length" : "stop",
    usage: {
      prompt_tokens: prompt,
      completion_tokens: usage.output,
      total_tokens: prompt + usage.output,
      prompt_tokens_details: { cached_tokens: usage.cacheRead, cache_write_tokens: usage.cacheWrite },
    },
  }
}

// errorResponse is a failure as the built-in answered it. None marks the
// account lapsed: the built-in's 401s (a key Devin turned away, none to
// send) were answered without touching the account, so each says
// X-Magpie-Sign-In: kept — as a success does, which cleared nothing either.
const errorResponse = ({ status, message, retryAfter }) =>
  new Response(JSON.stringify({ error: { message, type: "devin_error", code: status } }), {
    status,
    headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept", ...(retryAfter ? { "Retry-After": retryAfter } : {}) },
  })

async function* prepend(first, rest) {
  yield first
  yield* rest
}

// roundtrip sends a chat to GetChatMessage and answers with its event
// iterator, or an error ({status, message}).
// A wire is how a request is read: chat completions' (also used for
// Responses after responsesChat) or Anthropic Messages'.
const CHAT_WIRE = { effort: (chat) => effortOf(chat.reasoning_effort), build }

const MESSAGES_WIRE = { effort: anthropicEffort, build: buildMessages }

async function roundtrip({ key, server, families, fetch: fetchImpl = fetch }, chat, signal, wire = CHAT_WIRE) {
  const uid = variantFor(families, chat.model, wire.effort(chat))
  let body
  try { body = frame(wire.build(chat, uid, key)) }
  catch (e) { return { status: 400, message: e.message } }
  let res
  try {
    res = await fetchImpl(server + CHAT_RPC, {
      method: "POST",
      redirect: "error",
      headers: { "Content-Type": "application/connect+proto", "Connect-Protocol-Version": "1", ...(body[0] & 1 ? { "Connect-Content-Encoding": "gzip" } : {}), Authorization: `Basic ${key}-${key}` },
      body,
      signal,
    })
  } catch (e) {
    return { status: 502, message: e.message }
  }
  if (!res.ok) return { ...failure(res.status, (await res.text()).slice(0, 1 << 20)), retryAfter: res.headers.get("retry-after") }
  // an error comes as the stream's end, before anything else: read that
  // far so it is answered with its own status
  const fr = frames(res.body)
  let first
  try {
    first = await fr.next()
  } catch (e) {
    return { status: 502, message: "the reply broke off: " + e.message }
  }
  if (first.done) return { status: 502, message: "the reply broke off: EOF" }
  if (first.value.end) {
    const e = failure(200, dec.decode(first.value.data))
    return e.status < 300 ? { status: 502, message: "an empty reply" } : e
  }
  // 先等到实际内容或错误，才能让网关在空回复时切换渠道。
  const source = events(prepend(first.value, fr), { allowEmptyLength: wire === MESSAGES_WIRE && chat.max_tokens === 1 })
  const head = await source.next()
  if (head.done) return { status: 502, message: "an empty reply" }
  if (head.value.error) {
    await fr.return?.()
    return head.value.error
  }
  return { it: prepend(head.value, source) }
}

// complete answers a chat completion through GetChatMessage.
async function complete({ key, server, families }, chat, signal) {
  const rt = await roundtrip({ key, server, families }, chat, signal)
  if (!rt.it) return errorResponse(rt)
  const it = rt.it
  const id = "chatcmpl-" + randomBytes(12).toString("hex")
  const created = Math.floor(Date.now() / 1000)

  if (!chat.stream) {
    const msg = { role: "assistant", content: "" }
    let reasoning = ""
    const thinking = []
    const calls = []
    let stop = "stop"
    let usage
    for await (const e of it) {
      if (e.error) return errorResponse(e.error)
      if (e.text) msg.content += e.text
      if (e.reasoning) reasoning += e.reasoning
      if (e.signed) thinking.push(e.signed)
      if (e.tool) calls.push({ id: e.tool.id, type: "function", function: { name: e.tool.name, arguments: "" } })
      if (e.args) calls[e.args.index].function.arguments += e.args.text
      if (e.stop) [stop, usage] = [e.stop, e.usage]
    }
    if (reasoning) msg.reasoning_content = reasoning
    if (thinking.length) {
      msg.devin_thinking = thinking
      if (thinking.length === 1) {
        msg.reasoning_signature = thinking[0].signature
        msg.reasoning_origin = thinking[0].origin
        // The signed text, including an empty string, is authoritative.
        msg.reasoning_content = thinking[0].text
      }
    }
    if (calls.length) msg.tool_calls = calls
    return Response.json({ id, object: "chat.completion", created, model: chat.model, choices: [{ index: 0, message: msg, finish_reason: stop }], usage }, { headers: { "X-Magpie-Sign-In": "kept" } })
  }

  const chunk = (delta, finish_reason = null, extra = {}) =>
    enc.encode(`data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model: chat.model, choices: [{ index: 0, delta, finish_reason }], ...extra })}\n\n`)
  let began = false
  const stream = new ReadableStream({
    async pull(ctl) {
      if (!began) {
        began = true
        ctl.enqueue(chunk({ role: "assistant", content: "" }))
      }
      const r = await it.next()
      if (r.done) {
        ctl.enqueue(enc.encode("data: [DONE]\n\n"))
        return ctl.close()
      }
      const e = r.value
      if (e.text) ctl.enqueue(chunk({ content: e.text }))
      else if (e.reasoning) ctl.enqueue(chunk({ reasoning_content: e.reasoning }))
      else if (e.signed) ctl.enqueue(chunk({ devin_thinking: [e.signed], reasoning_signature: e.signed.signature, reasoning_origin: e.signed.origin }))
      else if (e.tool) ctl.enqueue(chunk({ tool_calls: [{ index: e.tool.index, id: e.tool.id, type: "function", function: { name: e.tool.name, arguments: "" } }] }))
      else if (e.args) ctl.enqueue(chunk({ tool_calls: [{ index: e.args.index, function: { arguments: e.args.text } }] }))
      else if (e.stop) ctl.enqueue(chunk({}, e.stop, { usage: e.usage }))
      else if (e.error) {
        ctl.enqueue(enc.encode(`data: ${JSON.stringify({ error: { message: e.error.message, code: e.error.status } })}\n\n`))
        ctl.close()
      }
    },
    cancel() {
      it.return?.()
    },
  })
  return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "X-Magpie-Sign-In": "kept" } })
}

// ---- SWE-2's Responses interface ------------------------------------------------------

// The provider's signed state belongs in an opaque Responses reasoning
// item. Seal the original triple locally, scoped to the signed-in account,
// so a restart needs no cache and a different account cannot replay it.
// This envelope is never sent to Devin: build() sends the original fields.
const STATE_AAD = Buffer.from("magpie-devin-reasoning-v1")

const stateKey = (key) => createHash("sha256").update(STATE_AAD).update("\0").update(key).digest()

function sealThinking(thought, key, unsigned = false) {
  const nonce = randomBytes(12)
  const cipher = createCipheriv("aes-256-gcm", stateKey(key), nonce)
  cipher.setAAD(unsigned ? Buffer.from("magpie-devin-unsigned-v1") : STATE_AAD)
  const body = Buffer.concat([cipher.update(JSON.stringify(thought), "utf8"), cipher.final()])
  return (unsigned ? "dvru1_" : "dvrs1_") + Buffer.concat([nonce, cipher.getAuthTag(), body]).toString("base64url")
}

function openThinking(value, key) {
  if (typeof value !== "string" || !/^dvr[su]1_/.test(value)) throw new Error("reasoning state is not from this Devin plugin")
  const unsigned = value.startsWith("dvru1_")
  try {
    const raw = Buffer.from(value.slice(6), "base64url")
    if (raw.length < 29) throw new Error("short state")
    const cipher = createDecipheriv("aes-256-gcm", stateKey(key), raw.subarray(0, 12))
    cipher.setAAD(unsigned ? Buffer.from("magpie-devin-unsigned-v1") : STATE_AAD)
    cipher.setAuthTag(raw.subarray(12, 28))
    const b = JSON.parse(Buffer.concat([cipher.update(raw.subarray(28)), cipher.final()]).toString("utf8"))
    if (typeof b.text !== "string" || (unsigned ? (b.signature !== undefined || b.origin !== undefined) : (typeof b.signature !== "string" || !b.signature || typeof b.origin !== "string" || !b.origin))) throw new Error("bad state")
    return b
  } catch {
    throw new Error("Devin reasoning state is damaged or belongs to another account")
  }
}

const responseFlatName = (namespace, name) => {
  const flat = namespace + "__" + name
  return flat.length <= 64 ? flat : flat.slice(0, 55) + "_" + createHash("sha256").update(namespace + "\0" + name).digest("hex").slice(0, 8)
}

// Match magpie's existing lowering of Codex's function, namespace,
// free-form and client tool-search definitions (gateway/responses.go).
function responseTools(req) {
  const tools = [], named = new Map()
  const lower = (t, namespace = "") => {
    if (t.type === "namespace") { for (const child of t.tools ?? []) lower(child, t.name); return }
    if (t.type === "tool_search" && t.execution !== "client") throw new Error("Devin requires client tool search")
    if (!["function", "custom", "tool_search"].includes(t.type)) throw new Error(`unsupported Devin Responses tool: ${t.type}`)
    const name = t.type === "tool_search" ? "tool_search" : t.name
    if (!name) throw new Error("Devin tool has no name")
    const flat = namespace ? responseFlatName(namespace, name) : name
    if (named.has(flat)) return
    named.set(flat, { type: t.type, name, namespace })
    let description = t.description ?? "", schema = t.parameters
    if (t.type === "custom") {
      schema = { type: "object", properties: { input: { type: "string", description: "The complete free-form input, exactly as it is to be run." } }, required: ["input"], additionalProperties: false }
      description += "\n\nPut the tool's complete free-form input in the input string. It is passed on as written."
      if (t.format?.type === "grammar") description += `\n\nInput follows this ${t.format.syntax || ""} grammar:\n${t.format.definition ?? ""}`
    }
    tools.push({ type: "function", function: { name: flat, description, parameters: schema } })
  }
  for (const t of req.tools ?? []) lower(t)
  for (const item of Array.isArray(req.input) ? req.input : []) if (item.type === "tool_search_output") for (const t of item.tools ?? []) lower(t)
  return { tools, named }
}

function responsesChat(req, key) {
  const lowered = responseTools(req)
  const messages = []
  if (req.instructions) messages.push({ role: "system", content: req.instructions })
  let assistant = null
  const flush = () => { if (assistant) messages.push(assistant); assistant = null }
  const reply = () => (assistant ??= { role: "assistant", content: [], tool_calls: [], devin_thinking: [] })
  const content = (c) => typeof c === "string" ? [{ type: "text", text: c }] : (c ?? []).map((p) => {
    if (["input_text", "output_text", "text"].includes(p.type)) return { type: "text", text: p.text ?? "" }
    if (p.type === "input_image" && typeof p.image_url === "string") return { type: "image_url", image_url: { url: p.image_url } }
    throw new Error(`unsupported Devin Responses content: ${p.type}`)
  })
  const input = typeof req.input === "string" ? [{ role: "user", content: req.input }] : req.input ?? []
  for (const item of input) {
    if (item.type === "reasoning") {
      // A summary alone is no full native thought. Only our authenticated
      // envelope may carry full unsigned reasoning from a SWE reply.
      if (item.encrypted_content) reply().devin_thinking.push(openThinking(item.encrypted_content, key))
    } else if (["function_call", "custom_tool_call", "tool_search_call"].includes(item.type)) {
      const name = item.type === "tool_search_call" ? "tool_search" : item.namespace ? responseFlatName(item.namespace, item.name) : item.name
      const args = item.type === "custom_tool_call" ? JSON.stringify({ input: item.input ?? "" }) : typeof item.arguments === "string" ? item.arguments : JSON.stringify(item.arguments ?? {})
      reply().tool_calls.push({ id: item.call_id, type: "function", function: { name, arguments: args } })
    } else if (["function_call_output", "custom_tool_call_output", "tool_search_output"].includes(item.type)) {
      flush()
      const output = item.type === "tool_search_output" ? "Available tools: " + (item.tools ?? []).flatMap((t) => t.type === "namespace" ? (t.tools ?? []).map((c) => responseFlatName(t.name, c.name)) : [t.name]).join(", ") : item.output
      messages.push({ role: "tool", tool_call_id: item.call_id, content: content(output) })
    } else if (!item.type || item.type === "message") {
      if (item.role === "assistant") reply().content.push(...content(item.content))
      else {
        flush()
        messages.push({ role: item.role, content: content(item.content) })
      }
    } else throw new Error(`unsupported Devin Responses input: ${item.type}`)
  }
  flush()
  return {
    model: req.model, messages, stream: req.stream, max_completion_tokens: req.max_output_tokens,
    reasoning_effort: req.reasoning?.effort, temperature: req.temperature, top_p: req.top_p,
    response_format: req.text?.format,
    tools: lowered.tools,
    ...(req.tool_choice === "none" ? { tool_choice: "none" } : {}),
  }
}

async function* responsesEvents(it, model, key, named = new Map()) {
  const response = { id: "resp_" + randomBytes(12).toString("hex"), object: "response", created_at: Math.floor(Date.now() / 1000),
    model, status: "in_progress", output: [], error: null, incomplete_details: null }
  let sequence = 0
  const event = (type, data) => ({ type, sequence_number: sequence++, ...data })
  yield event("response.created", { response: structuredClone(response) })
  yield event("response.in_progress", { response: structuredClone(response) })
  let current = null, index = -1, call = -1, thinking = "", callArgs = ""
  function* finishItem() {
    if (!current) return
    if (current.type === "reasoning" && current.summary.length) {
      yield event("response.reasoning_summary_text.done", { item_id: current.id, output_index: index, summary_index: 0, text: current.summary[0].text })
      yield event("response.reasoning_summary_part.done", { item_id: current.id, output_index: index, summary_index: 0, part: current.summary[0] })
    } else if (current.type === "message") {
      yield event("response.output_text.done", { item_id: current.id, output_index: index, content_index: 0, text: current.content[0].text })
      yield event("response.content_part.done", { item_id: current.id, output_index: index, content_index: 0, part: current.content[0] })
    } else if (current.type === "function_call") {
      yield event("response.function_call_arguments.done", { item_id: current.id, output_index: index, arguments: current.arguments })
    } else if (current.type === "custom_tool_call") {
      const parsed = JSON.parse(callArgs || "{}")
      current.input = typeof parsed === "string" ? parsed : typeof parsed.input === "string" ? parsed.input : callArgs
      yield event("response.custom_tool_call_input.delta", { item_id: current.id, output_index: index, delta: current.input })
      yield event("response.custom_tool_call_input.done", { item_id: current.id, output_index: index, input: current.input })
    } else if (current.type === "tool_search_call") {
      current.arguments = JSON.parse(callArgs || "{}")
      yield event("response.function_call_arguments.done", { item_id: current.id, output_index: index, arguments: callArgs })
    }
    current.status = "completed"
    response.output.push(current)
    yield event("response.output_item.done", { output_index: index, item: current })
    current = null
  }
  function* openItem(item) {
    yield* finishItem()
    current = { ...item, status: "in_progress" }
    index++
    yield event("response.output_item.added", { output_index: index, item: structuredClone(current) })
  }
  for await (const e of it) {
    if (e.error) throw Object.assign(new Error(e.error.message), { status: e.error.status })
    if (e.reasoning) {
      thinking += e.reasoning
      if (current?.type !== "reasoning" || current.encrypted_content) yield* openItem({ type: "reasoning", id: "rs_" + randomBytes(12).toString("hex"), summary: [] })
      if (!current.summary.length) {
        current.summary.push({ type: "summary_text", text: "" })
        yield event("response.reasoning_summary_part.added", { item_id: current.id, output_index: index, summary_index: 0, part: structuredClone(current.summary[0]) })
      }
      current.summary[0].text += e.reasoning
      yield event("response.reasoning_summary_text.delta", { item_id: current.id, output_index: index, summary_index: 0, delta: e.reasoning })
    } else if (e.signed) {
      if (!e.signed.origin) throw new Error("Devin returned signed thinking without its origin")
      if (thinking !== e.signed.text) throw new Error("Devin's signed thinking does not match its streamed text")
      thinking = ""
      if (current?.type !== "reasoning") yield* openItem({ type: "reasoning", id: "rs_" + randomBytes(12).toString("hex"), summary: [] })
      current.encrypted_content = sealThinking(e.signed, key)
      yield* finishItem()
    } else if (e.text) {
      if (current?.type !== "message") {
        yield* openItem({ type: "message", id: "msg_" + randomBytes(12).toString("hex"), role: "assistant", content: [{ type: "output_text", text: "", annotations: [] }] })
        yield event("response.content_part.added", { item_id: current.id, output_index: index, content_index: 0, part: structuredClone(current.content[0]) })
      }
      current.content[0].text += e.text
      yield event("response.output_text.delta", { item_id: current.id, output_index: index, content_index: 0, delta: e.text })
    } else if (e.tool) {
      call = e.tool.index
      // Close the prior custom call before resetting its buffered input.
      yield* finishItem()
      callArgs = ""
      const info = named.get(e.tool.name)
      if (info?.type === "custom") yield* openItem({ type: "custom_tool_call", id: "ctc_" + randomBytes(12).toString("hex"), call_id: e.tool.id, name: info.name, ...(info.namespace ? { namespace: info.namespace } : {}), input: "" })
      else if (info?.type === "tool_search") yield* openItem({ type: "tool_search_call", id: "tsc_" + randomBytes(12).toString("hex"), call_id: e.tool.id, execution: "client", arguments: {} })
      else yield* openItem({ type: "function_call", id: "fc_" + randomBytes(12).toString("hex"), call_id: e.tool.id, name: info?.name ?? e.tool.name,
        ...(info?.namespace ? { namespace: info.namespace, encrypted_function_args: [] } : {}), arguments: "" })
    } else if (e.args) {
      if (!["function_call", "custom_tool_call", "tool_search_call"].includes(current?.type) || e.args.index !== call) throw new Error("Devin returned arguments outside their tool call")
      callArgs += e.args.text
      if (current.type === "function_call") current.arguments += e.args.text
      if (current.type !== "custom_tool_call") yield event("response.function_call_arguments.delta", { item_id: current.id, output_index: index, delta: e.args.text })
    } else if (e.stop) {
      // SWE Flash can return full reasoning without a vendor signature.
      // Wait to the end so a late signature wins. Seal only native text,
      // never an incoming client summary; replay uses field 11 alone.
      if (thinking && sweModel(model)) {
        if (current?.type !== "reasoning") yield* openItem({ type: "reasoning", id: "rs_" + randomBytes(12).toString("hex"), summary: [] })
        current.encrypted_content = sealThinking({ text: thinking }, key, true)
        thinking = ""
      }
      yield* finishItem()
      response.status = e.stop === "length" ? "incomplete" : "completed"
      if (e.stop === "length") response.incomplete_details = { reason: "max_output_tokens" }
      response.usage = { input_tokens: e.usage.prompt_tokens, output_tokens: e.usage.completion_tokens, total_tokens: e.usage.total_tokens,
        input_tokens_details: { cached_tokens: e.usage.prompt_tokens_details?.cached_tokens ?? 0 } }
      yield event(e.stop === "length" ? "response.incomplete" : "response.completed", { response })
      return
    }
  }
}

async function completeResponses(auth, req, signal) {
  let chat
  try { chat = responsesChat(req, auth.key) }
  catch (e) { return errorResponse({ status: 400, message: e.message }) }
  const rt = await roundtrip(auth, chat, signal)
  if (!rt.it) return errorResponse(rt)
  const it = responsesEvents(rt.it, req.model, auth.key, responseTools(req).named)
  if (!req.stream) {
    try {
      for await (const e of it) if (["response.completed", "response.incomplete"].includes(e.type)) return Response.json(e.response, { headers: { "X-Magpie-Sign-In": "kept" } })
      return errorResponse({ status: 502, message: "Devin's reply ended before completion" })
    } catch (e) { return errorResponse({ status: e.status ?? 502, message: e.message }) }
  }
  const stream = new ReadableStream({
    async pull(ctl) {
      try {
        const r = await it.next()
        if (r.done) return ctl.close()
        ctl.enqueue(enc.encode(`event: ${r.value.type}\ndata: ${JSON.stringify(r.value)}\n\n`))
      } catch (e) {
        ctl.enqueue(enc.encode(`event: error\ndata: ${JSON.stringify({ type: "error", code: "server_error", message: e.message })}\n\n`))
        ctl.close()
      }
    },
    cancel() { return it.return?.() },
  })
  return new Response(stream, { headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "X-Magpie-Sign-In": "kept" } })
}

// ---- Claude's Messages interface ------------------------------------------------------

// Claude must use Messages at the plugin boundary: Chat Completions has
// no standard field for its signatures, so magpie's Chat translator cannot
// seal/replay them for Codex. The upstream remains Devin's Connect RPC.

// Claude Code's billing line, a system block of its own whose cch changes
// every turn: Devin would read it as the prompt's first words, and no
// turn's prefix would be the last's (upstream 0.1.28)
const BILLING_LINE = /^x-anthropic-billing-header:(\s*[A-Za-z_]+=[^;\s]*;)*\s*(\n|$)/

// marked says whether the client asked for the cache to end at a block.
const marked = (b) => !!(b && typeof b === "object" && b.cache_control && typeof b.cache_control === "object")

// anthropicImage is an image block as Devin takes one: inline bytes only.
function anthropicImage(b) {
  if (b.source?.type !== "base64" || !b.source.data) throw new Error("Devin requires inline base64 images")
  return { data: b.source.data, type: b.source.media_type || "image/png" }
}

// anthropicEffort is the effort a Messages request asks for: magpie's
// output_config effort first, else the thinking budget's; none with the
// thinking turned off.
function anthropicEffort(req) {
  const named = effortOf(req.output_config?.effort ?? req.reasoning_effort)
  if (named) return named
  const t = req.thinking?.type
  if (t !== "enabled" && t !== "adaptive") return ""
  const n = Number(req.thinking?.budget_tokens) || 0
  return n <= 0 ? "" : n <= 4096 ? "low" : n <= 12000 ? "medium" : n <= 24000 ? "high" : "xhigh"
}

// buildMessages is the GetChatMessage request for a Messages request, to
// the model uid, shaped as the Devin CLI sends its own (captured from CLI
// 3000.11.3 and the desktop's 3000.11.234):
//   - each system and user text block is a prompt of its own, in order,
//     never joined: the CLI sends its context as several user prompts;
//   - a block the client marked with cache_control carries
//     prompt_cache_options (field 8): Devin's cache ends only at a prompt
//     that says so, and only at its end (upstream 0.1.28, #566);
//   - an assistant turn is one message holding its text, its calls and its
//     signed thought (fields 11/12/18), returned exactly as received. A
//     turn with several signed thoughts gets one message per thought, as
//     protobuf's fields are singular, with the calls on the last;
//   - a failed tool_result says so in its text, "Error: ...", as magpie's
//     gateway does on Chat (upstream 0.1.29): Devin has no failed flag.
// Unsupported blocks are refused rather than silently dropped.
function buildMessages(req, uid, key) {
  if (!claudeModel(req.model)) throw new Error("the Messages interface is available for Claude models only")
  const blocksOf = (content) => (typeof content === "string" ? (content ? [{ type: "text", text: content }] : []) : Array.isArray(content) ? content : [])
  const system = []
  const systemBlock = (b, from) => {
    if (b?.type !== "text" || typeof b.text !== "string") throw new Error(`unsupported Devin ${from} block: ${b?.type}`)
    const text = b.text.replace(BILLING_LINE, "")
    if (text.trim()) system.push({ role: USER, text, cache: marked(b) })
    else if (marked(b) && system.length) system[system.length - 1].cache = true
  }
  for (const b of blocksOf(req.system)) systemBlock(b, "system")

  const msgs = []
  const notices = [] // inline notices wait until all pending results arrive
  let pending = [] // calls the last reply made, not yet answered
  const answer = () => {
    for (const c of pending) msgs.push({ role: TOOL, callID: c.id, text: NO_RESULT })
    pending = []
    msgs.push(...notices)
    notices.length = 0
  }
  // Messages alternate roles; two of one role in a row are one turn
  // (yetone/magpie#1275: an agent may split a turn's parallel calls)
  const turns = []
  for (const m of req.messages ?? []) {
    if (!["user", "assistant", "system", "developer"].includes(m?.role)) continue
    if (["system", "developer"].includes(m.role) && !blocksOf(m.content).some((b) => b?.type === "text" && b.text)) continue
    const last = turns.at(-1)
    if (last?.role === m.role) last.blocks.push(...blocksOf(m.content))
    else turns.push({ role: m.role, blocks: [...blocksOf(m.content)] })
  }

  for (const t of turns) {
    if (t.role === "assistant") {
      const groups = [] // one per signed thought, and the text after it
      let group = null
      const open = () => (group ??= (groups.push({ texts: [], thinking: undefined, cache: false }), groups.at(-1)))
      const calls = []
      for (const b of t.blocks) {
        if (b?.type === "thinking") {
          // Keep multiple signed blocks distinct, including ones with no
          // visible text; unsigned reasoning is never given a signature
          // and is left out without splitting the turn
          if (b.signature) {
            group = null
            open().thinking = { text: b.thinking ?? "", signature: b.signature, origin: "anthropic" }
          }
          if (marked(b)) open().cache = true
        } else if (b?.type === "text") {
          if (b.text) open().texts.push(b.text)
          if (marked(b)) open().cache = true
        } else if (b?.type === "tool_use") {
          if (!b.name) throw new Error("a tool_use without a name")
          calls.push({ id: inID(b.id), name: b.name, args: argsOf(b.input ?? {}) })
          if (marked(b)) open().cache = true
        } else throw new Error(`unsupported Devin assistant block: ${b?.type}`)
      }
      if (calls.length && !groups.length) open()
      const own = groups
        .map((g) => ({ role: ASSISTANT, text: g.texts.join("\n\n"), calls: [], thinking: g.thinking, cache: g.cache }))
        .filter((m, i) => m.text || m.thinking || (calls.length && i === groups.length - 1))
      if (!own.length) continue
      if (calls.length) {
        // the calls go on the last message; a mark among them goes with them
        const last = own.at(-1)
        last.calls = calls
        last.cache ||= groups.at(-1).cache
      }
      answer()
      msgs.push(...own)
      // a copy: answering a call takes it off pending, never off the reply
      pending = [...calls]
      continue
    }
    let held = [] // images ahead of the user's next words in this turn
    let words = null // the turn's last prompt of the user's own
    for (const b of t.blocks) {
      if (b?.type === "tool_result") {
        // only a call just made is answered, and only once
        const i = pending.findIndex((c) => c.id === inID(b.tool_use_id))
        if (i < 0) continue
        const inner = blocksOf(b.content)
        const texts = [], images = []
        for (const x of inner) {
          if (x?.type === "text") { if (x.text) texts.push(x.text) }
          else if (x?.type === "image") images.push(anthropicImage(x))
          else throw new Error(`unsupported Devin content block: ${x?.type}`)
        }
        const said = texts.join("\n\n") || "(no output)"
        msgs.push({ role: TOOL, callID: pending[i].id, text: b.is_error ? "Error: " + said : said, images, cache: marked(b) || marked(inner.at(-1)) })
        pending.splice(i, 1)
        if (!pending.length) answer()
        words = null
        continue
      }
      if (b?.type === "text") {
        if (!b.text) {
          if (marked(b) && words) words.cache = true
          continue
        }
        const notice = t.role === "system" || t.role === "developer"
        if (!notice) answer()
        words = { role: USER, text: b.text, images: held, cache: marked(b) }
        held = []
        if (notice && pending.length) notices.push(words)
        else msgs.push(words)
        continue
      }
      if (b?.type !== "image") throw new Error(`unsupported Devin content block: ${b?.type}`)
      const im = anthropicImage(b)
      // an image goes with the words it follows, or the next ones
      if (words) {
        words.images.push(im)
        words.cache ||= marked(b)
      } else held.push(im)
    }
    if (held.length) {
      answer()
      msgs.push({ role: USER, text: "", images: held })
    }
  }
  answer()
  const last = msgs.at(-1)
  if (!last || (last.role === ASSISTANT && !last.calls.length)) msgs.push({ role: USER, text: "Please proceed with the task." })

  // the instructions go ahead of the first user prompt as prompts of their
  // own (Devin turns away some agents' instructions in its system field):
  // the tools' descriptions, then each system block, Anthropic's order, so
  // a mark on the tools or the system covers what precedes it
  const f = req.output_config?.format
  const format = f?.type === "json_schema" ? formatText({ type: "json_schema", schema: f.schema }) : ""
  if (format) system.push({ role: USER, text: format })
  let tools = (req.tools ?? []).map((t) => {
    if (!t?.name || (t.type && t.type !== "custom")) throw new Error("Devin supports client function tools only")
    return { name: t.name, description: t.description ?? "", schema: objectRoot(t.input_schema), cache: marked(t) }
  })
  if (req.tool_choice?.type === "none") tools = []
  const described = toolDescriptions(tools)
  if (described) system.unshift({ role: USER, text: described, cache: tools.some((t) => t.cache) })
  if (system.length) {
    const at = msgs.findIndex((m) => m.role === USER)
    msgs.splice(at < 0 ? 0 : at, 0, ...system)
  }
  return encodeRequest(msgs, tools, { max: req.max_tokens, temperature: req.temperature, top_p: req.top_p }, uid, key)
}

const anthropicErrorBody = ({ status, message }) => ({ type: "error", error: {
  type: status === 401 ? "authentication_error" : status === 429 ? "rate_limit_error" : status === 400 ? "invalid_request_error" : "api_error", message,
} })

const anthropicError = (error) => Response.json(anthropicErrorBody(error), { status: error.status, headers: { "X-Magpie-Sign-In": "kept", ...(error.retryAfter ? { "Retry-After": error.retryAfter } : {}) } })

const anthropicUsage = (u = {}) => ({
  input_tokens: Math.max(0, (u.prompt_tokens ?? 0) - (u.prompt_tokens_details?.cached_tokens ?? 0) - (u.prompt_tokens_details?.cache_write_tokens ?? 0)),
  output_tokens: u.completion_tokens ?? 0,
  cache_read_input_tokens: u.prompt_tokens_details?.cached_tokens ?? 0,
  cache_creation_input_tokens: u.prompt_tokens_details?.cache_write_tokens ?? 0,
})

async function* anthropicEvents(it, model) {
  yield { type: "message_start", message: { id: "msg_" + randomBytes(12).toString("hex"), type: "message", role: "assistant", model,
    content: [], stop_reason: null, stop_sequence: null, usage: anthropicUsage() } }
  let index = -1
  let kind = ""
  let thinking = ""
  let call = -1
  const close = () => {
    if (!kind) return null
    kind = ""
    return { type: "content_block_stop", index }
  }
  const open = (type, content) => {
    kind = type
    index++
    return { type: "content_block_start", index, content_block: { type, ...content } }
  }
  for await (const e of it) {
    if (e.error) {
      throw Object.assign(new Error(e.error.message), { status: e.error.status })
    }
    if (e.reasoning) {
      if (kind !== "thinking") {
        const end = close()
        if (end) yield end
        thinking = ""
        yield open("thinking", { thinking: "", signature: "" })
      }
      thinking += e.reasoning
      yield { type: "content_block_delta", index, delta: { type: "thinking_delta", thinking: e.reasoning } }
    } else if (e.signed) {
      if (e.signed.origin !== "anthropic") throw new Error("a thought without a verified Anthropic origin cannot be returned as a Claude thinking block")
      if (kind !== "thinking") {
        const end = close()
        if (end) yield end
        thinking = ""
        yield open("thinking", { thinking: "", signature: "" })
      }
      if (thinking !== e.signed.text) throw new Error("Devin's signed thinking does not match its streamed text")
      yield { type: "content_block_delta", index, delta: { type: "signature_delta", signature: e.signed.signature } }
      yield close()
    } else if (e.text) {
      if (kind !== "text") {
        const end = close()
        if (end) yield end
        yield open("text", { text: "" })
      }
      yield { type: "content_block_delta", index, delta: { type: "text_delta", text: e.text } }
    } else if (e.tool) {
      const end = close()
      if (end) yield end
      call = e.tool.index
      yield open("tool_use", { id: e.tool.id, name: e.tool.name, input: {} })
    } else if (e.args) {
      if (kind !== "tool_use" || e.args.index !== call) throw new Error("Devin returned arguments outside their tool call")
      yield { type: "content_block_delta", index, delta: { type: "input_json_delta", partial_json: e.args.text } }
    } else if (e.stop) {
      const end = close()
      if (end) yield end
      yield { type: "message_delta", delta: { stop_reason: e.stop === "tool_calls" ? "tool_use" : e.stop === "length" ? "max_tokens" : "end_turn", stop_sequence: null }, usage: anthropicUsage(e.usage) }
      yield { type: "message_stop" }
      return
    }
  }
}

async function completeAnthropic(auth, req, signal) {
  // the request is built before anything is sent, so a block Devin can't
  // carry is refused with a 400 and no upstream call
  try {
    buildMessages(req, "", "")
  } catch (e) {
    return anthropicError({ status: 400, message: e.message })
  }
  const rt = await roundtrip(auth, req, signal, MESSAGES_WIRE)
  if (!rt.it) return anthropicError(rt)
  const it = anthropicEvents(rt.it, req.model)
  if (!req.stream) {
    let message
    const argumentsByBlock = new Map()
    try {
      for await (const e of it) {
        if (e.type === "error") return anthropicError({ status: 502, message: e.error.message })
        if (e.type === "message_start") message = e.message
        else if (e.type === "content_block_start") message.content[e.index] = e.content_block
        else if (e.type === "content_block_delta") {
          const b = message.content[e.index], d = e.delta
          if (d.type === "text_delta") b.text += d.text
          else if (d.type === "thinking_delta") b.thinking += d.thinking
          else if (d.type === "signature_delta") b.signature += d.signature
          else if (d.type === "input_json_delta") argumentsByBlock.set(e.index, (argumentsByBlock.get(e.index) ?? "") + d.partial_json)
        } else if (e.type === "message_delta") Object.assign(message, e.delta, { usage: e.usage })
      }
      for (const [index, args] of argumentsByBlock) message.content[index].input = JSON.parse(args || "{}")
    } catch (e) {
      return anthropicError({ status: e.status ?? 502, message: e.message })
    }
    return Response.json(message, { headers: { "X-Magpie-Sign-In": "kept" } })
  }
  const stream = new ReadableStream({
    async pull(ctl) {
      try {
        const r = await it.next()
        if (r.done) return ctl.close()
        ctl.enqueue(enc.encode(`event: ${r.value.type}\ndata: ${JSON.stringify(r.value)}\n\n`))
      } catch (e) {
        ctl.enqueue(enc.encode(`event: error\ndata: ${JSON.stringify(anthropicErrorBody({ status: e.status ?? 502, message: e.message }))}\n\n`))
        ctl.close()
      }
    },
    cancel() { return it.return?.() },
  })
  return new Response(stream, { headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "X-Magpie-Sign-In": "kept" } })
}

export { PB, parseConfigFamilies, parseFree, listed, complete, completeResponses, completeAnthropic, frame, inID };
