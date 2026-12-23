#!/usr/bin/env node
/**
 * CCK Model Context Protocol (MCP) Stdio Runtime Enforcement Bridge
 *
 * Implements newline-delimited JSON-RPC 2.0 over stdio and forwards ALL
 * tool discovery and tool calls fail-closed to the live CCK Control Plane
 * MCP Runtime Enforcement Gateway (/mcp). Zero mock stubs.
 */

import * as readline from 'readline';

const RAW_BASE_URL = (process.env.CCK_BASE_URL || '').trim();
const CCK_BASE_URL = (RAW_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
const BASE_URL_VALID = (() => {
  if (process.env.CCK_REQUIRE_BASE_URL === 'true' && !RAW_BASE_URL) {
    return { ok: false, reason: 'CCK_BASE_URL is required when CCK_REQUIRE_BASE_URL=true.' };
  }
  try {
    const u = new URL(CCK_BASE_URL);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return { ok: false, reason: `Unsupported CCK_BASE_URL protocol "${u.protocol}". Expected http: or https:.` };
    }
    return { ok: true, reason: '' };
  } catch {
    return { ok: false, reason: `Malformed CCK_BASE_URL "${CCK_BASE_URL}".` };
  }
})();
const CCK_API_KEY = process.env.CCK_API_KEY || '';
const CCK_SESSION_TOKEN = process.env.CCK_SESSION_TOKEN || '';
const _parsedTimeout = Number(process.env.CCK_MCP_TIMEOUT_MS);
const REQUEST_TIMEOUT_MS = Math.max(500, Number.isFinite(_parsedTimeout) && _parsedTimeout > 0 ? _parsedTimeout : 8000);

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
  terminal: false,
});

let currentSessionId: string | undefined;

async function forwardJsonRpcToControlPlane(reqObj: Record<string, unknown>): Promise<Record<string, unknown> | null> {
  const isNotification =
    reqObj.id === undefined ||
    reqObj.id === null ||
    (typeof reqObj.method === 'string' && reqObj.method.startsWith('notifications/'));

  if (!BASE_URL_VALID.ok) {
    if (isNotification) return null;
    const reason = `CCK MCP Gateway configuration invalid (${BASE_URL_VALID.reason}). Fail-closed BLOCK enforced.`;
    if (reqObj.method === 'tools/call') {
      return {
        jsonrpc: '2.0',
        id: reqObj.id ?? null,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                allowed: false,
                decision: 'BLOCK',
                downstream_dispatched: false,
                reason,
              }),
            },
          ],
          isError: true,
        },
      };
    }
    return {
      jsonrpc: '2.0',
      id: reqObj.id ?? null,
      error: { code: -32002, message: reason },
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  const bearer = CCK_API_KEY || CCK_SESSION_TOKEN;
  if (bearer) {
    headers['Authorization'] = `Bearer ${bearer}`;
  }
  if (CCK_API_KEY && CCK_API_KEY.startsWith('cck_live_')) {
    headers['x-api-key'] = CCK_API_KEY;
  }
  if (currentSessionId) {
    headers['Mcp-Session-Id'] = currentSessionId;
  }

  let forwardObj: Record<string, unknown> = reqObj;
  if (
    reqObj.method === 'tools/call' &&
    reqObj.params &&
    typeof reqObj.params === 'object'
  ) {
    const p = { ...(reqObj.params as Record<string, unknown>) };
    const args = p.arguments && typeof p.arguments === 'object' ? { ...(p.arguments as Record<string, unknown>) } : {};
    if (!args.lease_id && process.env.CCK_MCP_LEASE_ID) {
      args.lease_id = process.env.CCK_MCP_LEASE_ID;
    }
    if (!args.lease_token && process.env.CCK_MCP_LEASE_TOKEN) {
      args.lease_token = process.env.CCK_MCP_LEASE_TOKEN;
    }
    if (!args.certificate_id && process.env.CCK_MCP_CERTIFICATE_ID) {
      args.certificate_id = process.env.CCK_MCP_CERTIFICATE_ID;
    }
    if (!args.certificate_token && process.env.CCK_MCP_CERTIFICATE_TOKEN) {
      args.certificate_token = process.env.CCK_MCP_CERTIFICATE_TOKEN;
    }
    if (!args.approval_id && process.env.CCK_MCP_APPROVAL_ID) {
      args.approval_id = process.env.CCK_MCP_APPROVAL_ID;
    }
    p.arguments = args;
    forwardObj = { ...reqObj, params: p };
  }

  try {
    const res = await fetch(`${CCK_BASE_URL}/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify(forwardObj),
      signal: controller.signal,
    });

    const respSid = res.headers.get('mcp-session-id');
    if (respSid) {
      currentSessionId = respSid;
    }

    if (res.status === 202 || isNotification) {
      return null;
    }

    const rawText = await res.text();
    let payload: Record<string, unknown> | null = null;
    if (rawText) {
      try {
        payload = JSON.parse(rawText) as Record<string, unknown>;
      } catch {
        payload = null;
      }
    }

    if (payload && ('jsonrpc' in payload || 'result' in payload || 'error' in payload)) {
      return payload;
    }

    if (payload && (payload.error || payload.detail)) {
      const detailMsg = String(payload.detail || payload.error || `HTTP ${res.status}`);
      return {
        jsonrpc: '2.0',
        id: reqObj.id ?? null,
        error: {
          code: res.status === 401 || res.status === 403 ? -32003 : -32002,
          message: `HTTP ${res.status}: ${detailMsg}`,
        },
      };
    }

    throw new Error(`HTTP ${res.status} from CCK Control Plane: ${rawText.slice(0, 240) || 'Empty response'}`);
  } catch (err: unknown) {
    if (isNotification) {
      return null;
    }
    // Strict Fail-Closed Guarantee: Never synthesize ALLOW when CCK Control Plane is unreachable!
    const reason =
      err instanceof Error
        ? `CCK MCP Gateway unreachable (${err.message}). Fail-closed BLOCK enforced.`
        : 'CCK MCP Gateway unreachable. Fail-closed BLOCK enforced.';

    if (reqObj.method === 'tools/call') {
      return {
        jsonrpc: '2.0',
        id: reqObj.id ?? null,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                allowed: false,
                decision: 'BLOCK',
                downstream_dispatched: false,
                reason,
              }),
            },
          ],
          isError: true,
        },
      };
    }

    return {
      jsonrpc: '2.0',
      id: reqObj.id ?? null,
      error: {
        code: -32002,
        message: reason,
      },
    };
  } finally {
    clearTimeout(timer);
  }
}

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;

  let reqObj: Record<string, unknown>;
  try {
    reqObj = JSON.parse(trimmed) as Record<string, unknown>;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${message}` } }) + '\n'
    );
    return;
  }

  forwardJsonRpcToControlPlane(reqObj)
    .then((resp) => {
      if (resp !== null) {
        process.stdout.write(JSON.stringify(resp) + '\n');
      }
    })
    .catch((err: unknown) => {
      if (reqObj.id === undefined || reqObj.id === null) return;
      const message = err instanceof Error ? err.message : String(err);
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: reqObj.id ?? null,
          error: { code: -32002, message: `Fail-closed gateway bridge error: ${message}` },
        }) + '\n'
      );
    });
});
