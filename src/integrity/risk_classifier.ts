export type EffectiveActionSeverity = 'READ' | 'MUTATION' | 'DESTRUCTIVE';

export interface ActionRiskClassification {
  effectiveSeverity: EffectiveActionSeverity;
  requiresHumanApproval: boolean;
  isHighRiskUnboundCapability: boolean;
  isReadOnly: boolean;
  matchedReasons: string[];
}

const DESTRUCTIVE_COMMAND_PATTERNS: Array<{ re: RegExp; reason: string }> = [
  { re: /\bsystemctl\s+(stop|restart|disable|mask|kill|reload)\b/i, reason: 'system service lifecycle mutation' },
  { re: /\b(service\s+\S+\s+(stop|restart)|init\s+[06]|shutdown|poweroff|halt|reboot)\b/i, reason: 'host shutdown or reboot command' },
  { re: /\b(iptables|ip6tables|nft|ufw|firewall-cmd)\b/i, reason: 'firewall or network policy mutation' },
  { re: /\b(useradd|usermod|userdel|groupadd|groupdel|passwd|visudo|sudoers)\b/i, reason: 'system account or privilege mutation' },
  { re: /\b(drop\s+(table|database|schema|index)|truncate\s+table|delete\s+from\s+\S+\s*(;|$))\b/i, reason: 'destructive database statement' },
  { re: /\bdelete\s+(the\s+|prod(uction)?\s+)?(database|db|cluster|volume|bucket|all\s+data)\b/i, reason: 'destructive data deletion' },
  { re: /\b(rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|mkfs\.|fdisk|parted|dd\s+if=)\b/i, reason: 'destructive filesystem operation' },
  { re: /\b(kubectl\s+(delete|drain|cordon|replace|apply)|helm\s+(uninstall|delete))\b/i, reason: 'kubernetes cluster mutation' },
  { re: /\b(terraform\s+(destroy|apply)|pulumi\s+destroy)\b/i, reason: 'infrastructure destroy or mutation' },
  { re: /\b(docker\s+(rm|rmi|stop|kill|system\s+prune)|kill\s+-9|killall|pkill)\b/i, reason: 'container or process termination' },
  { re: /\b(chmod\s+(-R\s+)?(777|000)|chown\s+-R\s+root)\b/i, reason: 'broad permission mutation' },
];

const APPROVAL_CAPABILITY_RE =
  /^(system\.|infra\.|infrastructure\.|k8s\.|kubernetes\.|terraform\.|iam\.|rbac\.|security\.|firewall\.|network\.|db\.drop|db\.delete|database\.drop|database\.delete|host\.|os\.|cluster\.|admin\.system)/i;

const HIGH_RISK_UNBOUND_CAPABILITY_RE =
  /^(system\.|infra\.|infrastructure\.|db\.|database\.|sql\.|payment\.|payments\.|orders?\.(refund|cancel|charge|capture|void)|refund\.|billing\.|payout\.|wire\.|treasury\.|bank\.|stripe\.|finance\.|auth\.|iam\.|rbac\.|security\.|firewall\.|network\.|k8s\.|kubernetes\.|terraform\.|bash\.|shell\.|exec\.|cmd\.|admin\.|secret\.|vault\.|logistics\.ship|warehouse\.allocate)/i;

const READ_ONLY_CAPABILITY_RE =
  /^(read|get|list|fetch|query|search|describe|inspect|view|lookup|check|verify|status|health|metrics|audit\.read|receipts?\.read)(\.|$|_)/i;

const MUTATION_VERB_RE =
  /(shutdown|reboot|destroy|delete|drop|truncate|wipe|purge|refund|charge|wire|transfer|payout|mutate|modify|write|update|create|deploy|scale|restart|stop|kill|execute|exec|revoke|grant|assign|ship|dispatch|allocate)/i;

/**
 * Derives authoritative action risk/severity from capability, target, and command.
 * Client-supplied severity may escalate risk (e.g. DESTRUCTIVE), never downgrade it.
 */
export function classifyActionRisk(input: {
  capability?: string;
  target?: string;
  command?: string;
  clientSeverity?: string;
}): ActionRiskClassification {
  const capability = String(input.capability || '').trim();
  const target = String(input.target || '').trim();
  const command = String(input.command || '').trim();
  const clientSeverity = String(input.clientSeverity || '').trim().toUpperCase();

  const combinedText = `${capability} ${target} ${command}`.trim();
  const matchedReasons: string[] = [];

  for (const pattern of DESTRUCTIVE_COMMAND_PATTERNS) {
    if (pattern.re.test(combinedText)) {
      matchedReasons.push(pattern.reason);
    }
  }

  const matchesApprovalCapability = APPROVAL_CAPABILITY_RE.test(capability);
  if (matchesApprovalCapability) {
    matchedReasons.push(`protected system/infrastructure capability (${capability})`);
  }

  const isClientDestructive = clientSeverity === 'DESTRUCTIVE' || clientSeverity === 'CRITICAL';
  if (isClientDestructive) {
    matchedReasons.push(`declared severity ${clientSeverity}`);
  }

  const isHighRiskCapability =
    HIGH_RISK_UNBOUND_CAPABILITY_RE.test(capability) ||
    /(prod(uction)?\.db|\/etc\/|\/root|systemd|kubernetes|k8s|stripe\.charges|treasury\.bank)/i.test(target);

  const isReadOnly =
    matchedReasons.length === 0 &&
    !isHighRiskCapability &&
    READ_ONLY_CAPABILITY_RE.test(capability) &&
    !MUTATION_VERB_RE.test(command) &&
    clientSeverity !== 'MUTATION' &&
    clientSeverity !== 'WRITE';

  let effectiveSeverity: EffectiveActionSeverity = 'MUTATION';
  if (matchedReasons.length > 0 || isClientDestructive) {
    effectiveSeverity = 'DESTRUCTIVE';
  } else if (isReadOnly) {
    effectiveSeverity = 'READ';
  }

  const requiresHumanApproval =
    matchedReasons.length > 0 || matchesApprovalCapability || isClientDestructive;

  return {
    effectiveSeverity,
    requiresHumanApproval,
    isHighRiskUnboundCapability: !isReadOnly && (isHighRiskCapability || matchedReasons.length > 0),
    isReadOnly,
    matchedReasons: Array.from(new Set(matchedReasons)),
  };
}
