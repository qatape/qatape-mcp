#!/usr/bin/env node
import readline from 'node:readline';
import {
  SERVER_NAME,
  SERVER_VERSION,
  TOOL_DEFINITIONS,
  executeTool,
} from './tools.mjs';

const SUPPORTED_PROTOCOLS = new Set(['2024-11-05', '2025-03-26', '2025-06-18']);

export async function handleJsonRpcMessage(msg, deps = {}) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid Request' },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined;
  const method = String(msg.method || '');
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

  if (!hasId) {
    return null;
  }

  if (method === 'initialize') {
    const requested = String(params.protocolVersion || '');
    const negotiated = SUPPORTED_PROTOCOLS.has(requested) ? requested : '2024-11-05';
    return {
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: negotiated,
        capabilities: {
          tools: {
            listChanged: false,
          },
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
        instructions: 'Use QATape MCP tools to scan public staging/production URLs for leaked keys and missing security headers, audit Supabase RLS SQL schemas offline, check Apple App Store rejection risks, and generate live pre-launch badges.',
      },
    };
  }

  if (method === 'ping') {
    return {
      jsonrpc: '2.0',
      id: msg.id,
      result: {},
    };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        tools: TOOL_DEFINITIONS,
      },
    };
  }

  if (method === 'tools/call') {
    const toolName = String(params.name || '');
    const toolArgs = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
    try {
      const output = await executeTool(toolName, toolArgs, deps);
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          content: [{ type: 'text', text: output.text }],
          structuredContent: output.structured,
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          content: [{ type: 'text', text: `Error: ${err?.message || String(err)}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

function startStdioServer() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', async (rawLine) => {
    const line = rawLine.trim();
    if (!line) return;
    let parsed;
    try {
      parsed = JSON.parse(line);
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`,
      );
      return;
    }

    const response = await handleJsonRpcMessage(parsed);
    if (response !== null) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  });
}

const isDirectRun = process.argv[1] && new URL(`file://${process.argv[1]}`).href === import.meta.url;
if (isDirectRun) {
  startStdioServer();
}
