/**
 * CCK Action Gate Fail-Closed Guard
 *
 * Wraps or intercepts agent tool execution so that an action is NEVER
 * executed unless CCK returns an authoritative ALLOW verdict.
 */

import { CCKClient } from './client.js';
import { AgentAction, ExecutionVerdict } from './types.js';
import { CCKActionBlockedError, CCKApprovalRequiredError } from './errors.js';

export interface GuardOptions {
  client: CCKClient;
  action: AgentAction;
  verifyCommitBeforeLocalTool?: boolean;
  onAllow?: (verdict: ExecutionVerdict) => void;
  onBlock?: (verdict: ExecutionVerdict) => void;
}

/**
 * Execute a protected agent tool or external mutation with fail-closed safety.
 * When verifyCommitBeforeLocalTool is true, a second commit-time certificate check
 * is enforced through CCK Gateway before local tool invocation.
 */
export async function withCCKGuard<T>(
  options: GuardOptions,
  toolFn: () => Promise<T> | T
): Promise<T> {
  const verdict = await options.client.evaluateAction(options.action);

  if (verdict.decision === 'ALLOW') {
    if (options.verifyCommitBeforeLocalTool && (verdict.lease_id || verdict.certificate_id)) {
      const commitRes = await options.client.executeAction({
        ...options.action,
        lease_id: verdict.lease_id || verdict.certificate_id,
        lease_token: verdict.lease_token || verdict.certificate_token,
        certificate_id: verdict.certificate_id || verdict.lease_id,
        certificate_token: verdict.certificate_token || verdict.lease_token,
        effect_footprint: options.action.effect_footprint || verdict.effect_footprint,
        approval_id: options.action.approval_id || verdict.approval_id,
      });
      if (commitRes.decision !== 'ALLOW') {
        const failedVerdict: ExecutionVerdict = {
          ...verdict,
          decision: commitRes.decision,
          reason: commitRes.reason || 'Commit-time continuity verification failed',
        };
        options.onBlock?.(failedVerdict);
        throw new CCKActionBlockedError(failedVerdict);
      }
    }
    if (options.onAllow) {
      options.onAllow(verdict);
    }
    return await toolFn();
  }

  if (verdict.decision === 'BLOCK') {
    if (options.onBlock) {
      options.onBlock(verdict);
    }
    throw new CCKActionBlockedError(verdict);
  }

  if (verdict.decision === 'REQUIRE_APPROVAL') {
    throw new CCKApprovalRequiredError(verdict);
  }

  // Fall-through for REVALIDATE or any non-ALLOW verdict (strict fail-closed)
  throw new CCKActionBlockedError(verdict);
}

export async function withCCKProofGuard<T>(
  options: Omit<GuardOptions, 'verifyCommitBeforeLocalTool'>,
  toolFn: () => Promise<T> | T
): Promise<T> {
  return withCCKGuard({ ...options, verifyCommitBeforeLocalTool: true }, toolFn);
}
