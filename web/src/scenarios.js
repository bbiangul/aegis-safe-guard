// The demo scenarios. Each one is a list of inputs that is replayed, unchanged, against two worlds that differ
// only in the protection installed on the Safe. Nothing here decides the outcome: the contracts do.
import { maxUint256, zeroAddress } from 'viem'
import { createWorld, ETH, USD, HOUR, Op, POLICY } from './world.js'

const GUARD_ERRORS = new Set([
  'ActionRequiresSchedule',
  'ActionNotReady',
  'ActionExpired',
  'RefundNotAllowed',
  'NestedExecution',
])

const DEFAULT_COLUMNS = [
  { key: 'plain', label: 'Safe sem Guard', guard: false },
  { key: 'guarded', label: 'Safe com AegisSafeGuard', guard: true },
]

export const scenarios = [
  {
    id: 'rotina',
    title: 'Pagamento de rotina',
    kind: 'legítimo',
    summary:
      'Operações do dia a dia, dentro do limite de saída por janela. O Guard não deve atrapalhar nem pedir aprovação de ninguém.',
    steps: [
      {
        id: 'eth',
        who: 'Signatários',
        title: 'Pagam 5 ETH a um fornecedor',
        expect: { plain: 'ok', guarded: 'ok' },
        run: (w, safe) => w.exec(safe, { to: w.recipient.address, value: 5n * ETH }),
      },
      {
        id: 'token',
        who: 'Signatários',
        title: 'Transferem 20.000 mUSD',
        expect: { plain: 'ok', guarded: 'ok' },
        run: (w, safe) =>
          w.exec(safe, { to: w.token, data: w.encode('MockToken', 'transfer', [w.recipient.address, 20_000n * USD]) }),
      },
      {
        id: 'batch',
        who: 'Signatários',
        title: 'Enviam um lote MultiSend: 3 ETH + 10.000 mUSD',
        expect: { plain: 'ok', guarded: 'ok' },
        run: async (w, safe) =>
          w.exec(safe, {
            to: w.multiSend,
            operation: Op.DelegateCall,
            data: await w.multiSendData([
              { to: w.recipient.address, value: 3n * ETH },
              { to: w.token, data: w.encode('MockToken', 'transfer', [w.recipient.address, 10_000n * USD]) },
            ]),
          }),
      },
    ],
  },
  {
    id: 'assinatura-cega',
    title: 'Assinatura às cegas',
    kind: 'ataque',
    summary:
      'O padrão do caso Bybit (2025): a interface mostra uma transação comum, mas os signatários assinam um delegatecall que troca a implementação do Safe por um contrato do atacante. As assinaturas são válidas.',
    prepare: async (w) => ({
      swapper: await w.deploy('SingletonSwapper'),
      backdoor: await w.deploy('Backdoor'),
    }),
    steps: [
      {
        id: 'sign',
        who: 'Signatários',
        title: 'Assinam e enviam a transação adulterada',
        detail: 'delegatecall que sobrescreve o slot 0 do Safe, o ponteiro da implementação.',
        hostile: true,
        expect: { plain: 'ok', guarded: 'blocked' },
        text: { ok: 'As assinaturas são válidas e o Safe executa. A implementação agora é do atacante.' },
        run: (w, safe, x) =>
          w.exec(safe, {
            to: x.swapper,
            operation: Op.DelegateCall,
            data: w.encode('SingletonSwapper', 'swap', [x.backdoor]),
          }),
      },
      {
        id: 'sweep',
        who: 'Atacante',
        title: 'Chama a função de saque do contrato implantado',
        hostile: true,
        expect: { plain: 'ok', guarded: 'failed' },
        text: {
          ok: 'O contrato do atacante envia todo o ETH do Safe.',
          failed: 'A implementação não foi trocada: a função não existe no Safe.',
        },
        run: (w, safe) => w.send(w.attacker.address, safe, w.encode('Backdoor', 'sweep', [w.attacker.address])),
      },
    ],
  },
  {
    id: 'chaves',
    title: 'Chaves roubadas',
    kind: 'ataque',
    summary:
      'O ladrão controla 2 das 3 chaves e assina transações perfeitamente válidas. O Guard não distingue o ladrão do dono; ele limita o que sai sem espera e dá ao terceiro signatário tempo para vetar.',
    steps: [
      {
        id: 'drain',
        who: 'Ladrão',
        title: 'Tenta enviar os 1.000 ETH para si',
        hostile: true,
        expect: { plain: 'ok', guarded: 'blocked' },
        text: { ok: 'As assinaturas são válidas e o Safe executa.' },
        run: (w, safe) => w.exec(safe, { to: w.attacker.address, value: 1000n * ETH }),
      },
      {
        id: 'nibble',
        who: 'Ladrão',
        title: 'Leva o que cabe no limite da janela: 10 ETH',
        detail: 'Esta perda o Guard não evita. O limite é o quanto se aceita perder sem espera.',
        only: 'guarded',
        hostile: true,
        expect: { guarded: 'ok' },
        text: { ok: 'Cabe no limite e passa sem espera.' },
        run: (w, safe) => w.exec(safe, { to: w.attacker.address, value: 10n * ETH }),
      },
      {
        id: 'schedule',
        who: 'Ladrão',
        title: 'Agenda a saída dos 990 ETH restantes',
        detail: 'O agendamento emite um evento público. A espera é de 24 h.',
        only: 'guarded',
        expect: { guarded: 'ok' },
        text: { ok: 'Agendada. Executável em 24 h, se ninguém vetar.' },
        run: (w, safe) => w.schedule(safe, { to: w.attacker.address, value: 990n * ETH }),
      },
      {
        id: 'veto',
        who: 'Terceiro signatário',
        title: 'Vê o agendamento e veta',
        only: 'guarded',
        expect: { guarded: 'ok' },
        text: { ok: 'Vetada. Um signatário basta nesta configuração.' },
        run: async (w, safe) =>
          w.veto(w.owners[2], safe, await w.actionHash(safe, { to: w.attacker.address, value: 990n * ETH })),
      },
      {
        id: 'retry',
        who: 'Ladrão',
        title: 'Espera 24 h e tenta executar',
        only: 'guarded',
        wait: POLICY.delay,
        expect: { guarded: 'blocked' },
        run: (w, safe) => w.exec(safe, { to: w.attacker.address, value: 990n * ETH }),
      },
    ],
  },
  {
    id: 'aprovacao',
    title: 'Aprovação ilimitada',
    kind: 'ataque',
    summary:
      'Nada sai do Safe na transação assinada: ela só autoriza um terceiro a gastar. O dinheiro sai depois, numa transação que o Safe nunca vê.',
    steps: [
      {
        id: 'approve',
        who: 'Signatários',
        title: 'Assinam approve(atacante, ilimitado) no token',
        hostile: true,
        expect: { plain: 'ok', guarded: 'blocked' },
        text: { ok: 'O atacante agora pode gastar todo o saldo do token.' },
        run: (w, safe) =>
          w.exec(safe, { to: w.token, data: w.encode('MockToken', 'approve', [w.attacker.address, maxUint256]) }),
      },
      {
        id: 'pull',
        who: 'Atacante',
        title: 'Puxa 1.000.000 mUSD com transferFrom',
        hostile: true,
        expect: { plain: 'ok', guarded: 'failed' },
        text: { ok: 'Os tokens saem sem nenhuma transação do Safe.', failed: 'Sem autorização, o token recusa.' },
        run: (w, safe) =>
          w.send(
            w.attacker.address,
            w.token,
            w.encode('MockToken', 'transferFrom', [safe, w.attacker.address, 1_000_000n * USD]),
          ),
      },
    ],
  },
  {
    id: 'saque-grande',
    title: 'Saque grande legítimo',
    kind: 'custo',
    summary:
      'O preço da proteção. Um pagamento honesto de 100 ETH passa do limite e precisa de agendamento. Sem atestador a espera é de 24 h; com atestação de 2 de 3, cai para 10 minutos, nunca para zero.',
    steps: [
      {
        id: 'pay',
        who: 'Signatários',
        title: 'Pagam 100 ETH',
        expect: { plain: 'ok', guarded: 'blocked' },
        run: (w, safe) => w.exec(safe, { to: w.recipient.address, value: 100n * ETH }),
      },
      {
        id: 'schedule',
        who: 'Signatários',
        title: 'Agendam o pagamento',
        only: 'guarded',
        expect: { guarded: 'ok' },
        text: { ok: 'Agendado. Executável em 24 h.' },
        run: (w, safe) => w.schedule(safe, { to: w.recipient.address, value: 100n * ETH }),
      },
      {
        id: 'early',
        who: 'Signatários',
        title: 'Tentam executar na hora',
        only: 'guarded',
        expect: { guarded: 'blocked' },
        run: (w, safe) => w.exec(safe, { to: w.recipient.address, value: 100n * ETH }),
      },
      {
        id: 'expedite',
        who: 'Atestadores (2 de 3)',
        title: 'Assinam que a ação é esperada',
        detail: 'A atestação só encurta uma espera que os donos já iniciaram. Sozinha, não move nada.',
        only: 'guarded',
        expect: { guarded: 'ok' },
        text: { ok: 'Espera reduzida para 10 minutos.' },
        run: async (w, safe) =>
          w.expedite(safe, await w.actionHash(safe, { to: w.recipient.address, value: 100n * ETH })),
      },
      {
        id: 'execute',
        who: 'Signatários',
        title: 'Esperam 10 minutos e executam',
        only: 'guarded',
        wait: POLICY.expeditedDelay,
        expect: { guarded: 'ok' },
        run: (w, safe) => w.exec(safe, { to: w.recipient.address, value: 100n * ETH }),
      },
    ],
  },
  {
    id: 'permit',
    title: 'Limite conhecido: permit',
    kind: 'limite',
    summary:
      'Onde o Guard não protege. Com o fallback handler padrão, o Safe valida assinaturas de mensagens fora da cadeia (ERC-1271). O ladrão assina um permit e nunca envia uma transação pelo Safe, então nenhum Guard é chamado. A defesa é configurar o Safe sem fallback handler.',
    columns: [
      { key: 'guarded', label: 'Guard, Safe padrão', guard: true },
      { key: 'hardened', label: 'Guard, Safe sem fallback handler', guard: true, hardened: true },
    ],
    steps: [
      {
        id: 'permit',
        who: 'Ladrão',
        title: 'Assina um permit fora da cadeia e o apresenta ao token',
        detail: 'O token pergunta ao Safe se a assinatura vale. Nenhuma transação do Safe acontece.',
        hostile: true,
        expect: { guarded: 'ok', hardened: 'failed' },
        text: {
          ok: 'Aceito. O Guard não foi chamado.',
          failed: 'Sem fallback handler, o Safe não valida a assinatura.',
        },
        run: async (w, safe) => {
          const amount = 1_000_000n * USD
          const digest = await w.call('MockToken', w.token, 'permitDigest', [safe, w.attacker.address, amount])
          const messageHash = await w.call('CompatibilityFallbackHandler', w.handler, 'getMessageHashForSafe', [safe, digest])
          const signatures = await w.signOwners(messageHash)
          return w.send(
            w.attacker.address,
            w.token,
            w.encode('MockToken', 'permit1271', [safe, w.attacker.address, amount, signatures]),
          )
        },
      },
      {
        id: 'pull',
        who: 'Ladrão',
        title: 'Puxa 1.000.000 mUSD com transferFrom',
        hostile: true,
        expect: { guarded: 'ok', hardened: 'failed' },
        text: { ok: 'Os tokens saem sem nenhuma transação do Safe.', failed: 'Sem autorização, o token recusa.' },
        run: (w, safe) =>
          w.send(
            w.attacker.address,
            w.token,
            w.encode('MockToken', 'transferFrom', [safe, w.attacker.address, 1_000_000n * USD]),
          ),
      },
    ],
  },
]

const BLOCKED_TEXT = {
  ActionRequiresSchedule: 'Fora das regras: só executa se o Safe tiver agendado esta ação antes.',
  ActionNotReady: 'Agendada, mas o prazo ainda não venceu.',
  ActionExpired: 'O agendamento expirou.',
  RefundNotAllowed: 'Reembolso de gás não é permitido.',
  NestedExecution: 'Execução aninhada não é permitida.',
}

function classify(res) {
  if (res.ok) return 'ok'
  return GUARD_ERRORS.has(res.error.name) ? 'blocked' : 'failed'
}

function describe(step, status, res) {
  if (step.text?.[status]) return step.text[status]
  if (status === 'ok') return ''
  if (status === 'blocked') return BLOCKED_TEXT[res.error.name]
  return `Falhou (${res.error.name}).`
}

/** Runs one scenario in a fresh world for one column. */
async function runColumn(scenario, column) {
  const w = await createWorld()
  // Same salt in every world, so the Safe has the same address on both sides.
  const safe = await w.deploySafe({ salt: 1, fallbackHandler: column.hardened ? zeroAddress : w.handler })
  if (column.guard) await w.installGuard(safe, { forbidFallbackHandler: Boolean(column.hardened) })
  const extras = scenario.prepare ? await scenario.prepare(w) : {}

  const start = w.time
  const initial = await w.balances(safe)
  const results = {}
  for (const step of scenario.steps) {
    if (step.only && step.only !== column.key) {
      results[step.id] = { status: 'na' }
      continue
    }
    if (step.wait) w.advance(step.wait)
    const res = await step.run(w, safe, extras)
    const status = classify(res)
    results[step.id] = {
      status,
      text: describe(step, status, res),
      error: res.ok ? null : res.error.name,
      gasUsed: res.gasUsed,
      elapsed: w.time - start,
      safe: await w.balances(safe),
    }
  }

  const final = await w.balances(safe)
  const attacker = await w.balances(w.attacker.address)
  const recipient = await w.balances(w.recipient.address)
  return {
    safeAddress: safe,
    initial,
    final,
    attacker,
    recipient,
    elapsed: w.time - start,
    budget: column.guard
      ? { eth: await w.available(safe, zeroAddress), token: await w.available(safe, w.token) }
      : null,
    results,
  }
}

export function columnsOf(scenario) {
  return scenario.columns ?? DEFAULT_COLUMNS
}

/** Replays the scenario against each column and returns `{ [columnKey]: outcome }`. */
export async function runScenario(scenario) {
  const out = {}
  for (const column of columnsOf(scenario)) out[column.key] = await runColumn(scenario, column)
  return out
}

export { ETH, USD, HOUR, POLICY }
