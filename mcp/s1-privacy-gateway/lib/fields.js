/**
 * What a field holds, decided from its dotted path. Covers SDL EDR fields (src.process.user),
 * OCSF (actor.user.email_addr), the management API (agentComputerName) and Windows events.
 *
 * Returns an entity type, 'SAFE' (enumerations, hashes, times: rules run, the model does not),
 * or 'TEXT' for everything else, so an unknown field gets the full treatment.
 */
const snake = p => p.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2').toLowerCase()
  .replace(/[\s-]+/g, '_');

const RULES = [
  ['CUR', /(^|[._])(cursor|end_cursor|start_cursor|next_cursor|next_token|continuation_token)$/],
  ['SECRET', /(^|[._])(password|passwd|pwd|passphrase|secret|client_secret|api_key|api_token|access_token|refresh_token|private_key|credentials?)$/],
  ['BANK', /(^|[._])(pan|card_number|credit_card|iban|bank_account|account_number|cvv|cvc)$/],
  ['EMAIL', /(^|[._])(e?mail|e?mail_addr(ess)?(es)?|email_addrs|upn|user_principal_name|smtp_(from|to)|reply_to)$|(^|[.])email\.(from|to|cc|bcc|sender|recipients?)$/],
  ['PHONE', /(^|[._])(phone|phone_number|mobile|mobile_number|telephone|msisdn)$/],
  ['ADDR', /(^|[._])(street|street_address|postal_address|home_address|postal_code|zip|zip_code|lat|latitude|long|longitude|coordinates)$/],
  ['ID', /(^|[._])(ssn|national_id|tax_id|passport|passport_number|employee_(id|uid|number)|badge_id|serial_number|imei|imsi|iccid|credential_uid|date_of_birth|dob|birth_date)$/],
  ['ORG', /(^|\.)(account|site)[._]name$|(^|[._])((tenant|customer|company|org|organization)[._]name|company|organization|tenant|customer|department|ou_name)$/],
  ['PER', /(^|[._])(full_name|given_name|first_name|last_name|middle_name|surname|sn|employee_name)$|(user|person|manager|assignee|owner|creator|author|actor)[._]?(display_name|fullname)$|^display_name$/],
  ['DOM', /(^|[._])((user|agent|ad|endpoint|computer|machine|host|target|subject|logon|netbios|account|nt)[._]?domain([._]name)?|domain_name)$/],
  ['HOST', /(^|[._])(host_?name|computer_?name|machine_?name|workstation(_?name)?|server_?name|agent_name|real_agent_name|endpoint_name|device_name|asset_name|netbios_name|fqdn|computer)$|(^|[._])(endpoint|device|host|agent|computer|machine|workstation|asset)s?\.name$|^(host|endpoint|device|server_host)$/],
  ['ACC', /(^|[._])(user_?name|user|users|login|logon_?name|logged_?in_?user(_?name)?|last_logged_in_user_?name|(?:\w+_)?account_name|target_user_?name|subject_user_?name|process_user|run_as|principal|owner|created_by|updated_by|modified_by|creator|assignee|requester|initiated_by|effective_user|real_user|login_user)$|(^|[._])(user|owner|assignee|creator|principal|actor|manager)s?\.(name|login|uid_alt)$|_user_?name$/],
  ['UID', /(^|[._])(user|principal|owner|actor|manager)s?[._](uid|id|sid)$|(^|[._])(sid|user_sid|object_sid)$/],
  ['SAFE', /(^|[._])(sha1|sha256|md5|hash|imphash|ssdeep|uuid|guid|id|ids|uid|type|type_id|status|status_id|state|severity|severity_id|verdict|time|timestamp|date|created_at|updated_at|start_time|end_time|version|os_name|os_type|platform|arch|count|size|bytes|port|protocol|direction|category|category_name|class_name|activity_name|event_name|cell_type|elapsed_ms|query_id|storyline|storyline_id|mitre|tactic|technique|language|country|country_code|integrity_level|signed_status|exit_code|pid|ppid)$|(^|[._])(process|parent|image|module|driver|product|vendor|analytic|data_source|metadata|datasource)\.(name|vendor|vendor_name|category|version)$|(^|[._])(at|_time|_count|_ms|_id|_ids|_uid|_type|_status|_version|_port|_sha1|_sha256|_md5)$|_(at|time|count|ms|id|ids|type|status|version|port|sha1|sha256|md5)$|^event\./],
];

export function fieldType(path, extra = {}) {
  // any(src.process.user), array_agg_distinct(user) -> the field inside
  const inner = /^[a-z_]+\((.*)\)$/i.exec(path)?.[1] ?? path;
  if (extra[inner]) return extra[inner];
  const p = snake(inner);
  if (p === 'event.login.user_name' || /^event\.(login|logon)\./.test(p) && /user/.test(p)) return 'ACC';
  for (const [t, rx] of RULES) if (rx.test(p)) return t;
  return 'TEXT';
}

/**
 * PowerQuery can rename a column (| columns u = src.process.user, | group c = count() by h = endpoint.name),
 * so the result key no longer says what it holds. Map each alias back to its source fields.
 */
export function aliasTypes(query, extra = {}) {
  const out = {};
  const q = String(query ?? '').replace(/\/\/[^\n]*/g, '').replace(/\sby\s/gi, ' , ');
  // One level of nesting is enough for function calls such as lower(any(x)).
  const rx = /(?<![\w.'"])([A-Za-z_]\w*)\s*=(?![=~])\s*((?:[^,|()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))+)/g;
  for (let round = 0; round < 3; round++) {       // aliases of aliases
    for (const [, alias, expr] of q.matchAll(rx)) {
      const e = expr.replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, ' ')
        .replace(/\b(count|estimate_distinct|sum|avg|mean|len|percentile|p\d+)\s*\([^()]*\)/gi, ' ');
      const fields = [...e.matchAll(/[A-Za-z_][\w.]*(?!\s*\()/g)].map(m => m[0]);
      if (!fields.length) continue;
      const types = fields.map(f => out[f] ?? fieldType(f, extra));
      const hit = types.find(t => t !== 'SAFE' && t !== 'TEXT');
      // A concatenation (user + " " + host) is text; a plain copy keeps its type.
      const t = types.length > 1 && hit ? 'TEXT' : hit ?? (types.every(x => x === 'SAFE') ? 'SAFE' : 'TEXT');
      if (out[alias] === undefined || out[alias] === 'SAFE' || t !== 'SAFE') out[alias] = t;
    }
  }
  return out;
}

/** Aliases built from a field for which test(field) holds, for example a renamed command line. */
export function aliasesOf(query, test) {
  const out = new Set();
  for (const [, alias, expr] of String(query ?? '').replace(/\sby\s/gi, ' , ').matchAll(/(?<![\w.'"])([A-Za-z_]\w*)\s*=(?![=~])\s*([^|,]+)/g)) {
    if ([...expr.matchAll(/[A-Za-z_][\w.]*/g)].some(m => test(m[0]) || out.has(m[0]))) out.add(alias);
  }
  return out;
}
