import { formatUnits } from 'viem'
import { scenarios, columnsOf, runScenario, ETH, USD, POLICY } from './scenarios.js'

// Set when the repository is public; the link stays hidden while this is empty.
const REPO_URL = 'https://github.com/bbiangul/aegis-safe-guard'

const INITIAL = { eth: 1000n * ETH, token: 1_000_000n * USD }
const STEP_MS = matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 520

const $ = (id) => document.getElementById(id)
const el = (tag, className, text) => {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (text !== undefined) node.textContent = text
  return node
}

const number = new Intl.NumberFormat('pt-BR', { maximumFractionDigits: 2 })
const fmtEth = (wei) => `${number.format(Number(formatUnits(wei, 18)))} ETH`
const fmtUsd = (units) => `${number.format(Number(formatUnits(units, 6)))} mUSD`
const fmtGas = (gas) => number.format(Number(gas))

function fmtDuration(seconds) {
  const s = Number(seconds)
  if (s === 0) return 'imediato'
  if (s % 3600 === 0) return `${s / 3600} h`
  if (s >= 3600) return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`
  return `${Math.round(s / 60)} min`
}

function fmtAmounts({ eth, token }) {
  const parts = []
  if (eth > 0n) parts.push(fmtEth(eth))
  if (token > 0n) parts.push(fmtUsd(token))
  return parts.join(' e ')
}

const STATUS_LABEL = { ok: 'Executada', blocked: 'Bloqueada pelo Guard', failed: 'Falhou' }

let current = scenarios[0]
let runToken = 0

// ---- picker -------------------------------------------------------------------------------------

function renderPicker() {
  const picker = $('picker')
  picker.replaceChildren()
  for (const scenario of scenarios) {
    const tab = el('button', 'tab')
    tab.type = 'button'
    tab.role = 'tab'
    tab.dataset.kind = scenario.kind
    tab.setAttribute('aria-selected', String(scenario === current))
    tab.append(el('span', 'tab-title', scenario.title), el('span', 'tab-kind', scenario.kind))
    tab.addEventListener('click', () => select(scenario))
    picker.append(tab)
  }
}

function select(scenario) {
  current = scenario
  runToken += 1
  renderPicker()
  $('summary').textContent = scenario.summary
  $('run').disabled = false
  $('run').textContent = 'Executar cenário'
  renderTapes(null)
}

// ---- tapes --------------------------------------------------------------------------------------

function gauge(label, value, initial, format) {
  const row = el('div', 'gauge')
  const pct = initial === 0n ? 0 : Number((value * 1000n) / initial) / 10
  const track = el('div', 'gauge-track')
  const fill = el('div', 'gauge-fill')
  fill.style.width = `${pct}%`
  track.append(fill)
  row.dataset.drained = String(value < initial / 2n)
  row.append(el('span', 'gauge-value', format(value)), track)
  row.setAttribute('aria-label', `${label}: ${format(value)}`)
  return row
}

function renderHead(column, balances) {
  const head = el('div', 'tape-head')
  head.dataset.guard = String(column.guard)
  head.append(el('h3', 'tape-title', column.label))
  const gauges = el('div', 'gauges')
  gauges.append(gauge('ETH', balances.eth, INITIAL.eth, fmtEth), gauge('mUSD', balances.token, INITIAL.token, fmtUsd))
  head.append(gauges)
  return head
}

function renderCell(step, result) {
  const cell = el('div', 'cell')
  if (!result) {
    cell.dataset.status = 'pending'
    cell.append(el('span', 'cell-text', 'Aguardando execução.'))
    return cell
  }
  const hostileSuccess = result.status === 'ok' && step.hostile
  cell.dataset.status = hostileSuccess ? 'harm' : result.status
  if (result.status === 'na') {
    cell.append(el('span', 'cell-text', 'Não acontece deste lado.'))
    return cell
  }
  cell.append(el('span', 'chip', STATUS_LABEL[result.status]))
  if (result.text) cell.append(el('span', 'cell-text', result.text))
  return cell
}

function verdict(scenario, column, outcome) {
  const box = el('div', 'verdict')
  const lost = outcome.attacker.eth > 0n || outcome.attacker.token > 0n
  box.dataset.tone = lost ? 'loss' : 'kept'
  const lines = []
  if (scenario.kind === 'ataque' || scenario.kind === 'limite') {
    lines.push(lost ? `O atacante levou ${fmtAmounts(outcome.attacker)}.` : 'O atacante não levou nada.')
  }
  if (outcome.recipient.eth > 0n || outcome.recipient.token > 0n) {
    lines.push(`Pago ao destinatário: ${fmtAmounts(outcome.recipient)}.`)
    if (scenario.kind === 'custo') lines.push(`Tempo até o pagamento: ${fmtDuration(outcome.elapsed)}.`)
  }
  if (scenario.kind === 'legítimo') {
    const gas = scenario.steps.reduce((sum, s) => sum + (outcome.results[s.id].gasUsed ?? 0n), 0n)
    lines.push(`Gás de execução das três transações: ${fmtGas(gas)}.`)
    if (outcome.budget) lines.push(`Limite restante na janela: ${fmtAmounts(outcome.budget)}.`)
  }
  box.append(el('p', 'verdict-main', lines[0]))
  for (const line of lines.slice(1)) box.append(el('p', 'verdict-more', line))
  return box
}

/** `view` is null before a run, or `{ outcome, revealed }` while and after it. */
function renderTapes(view) {
  const columns = columnsOf(current)
  const tapes = $('tapes')
  tapes.replaceChildren()
  tapes.style.setProperty('--columns', columns.length)

  const lastRevealed = view ? current.steps.slice(0, view.revealed).at(-1) : null
  const heads = el('div', 'row row-heads')
  for (const column of columns) {
    let balances = INITIAL
    if (view) {
      // balances after the last revealed step that ran on this side
      for (const step of current.steps.slice(0, view.revealed)) {
        const r = view.outcome[column.key].results[step.id]
        if (r.safe) balances = r.safe
      }
    }
    heads.append(renderHead(column, balances))
  }
  tapes.append(heads)

  current.steps.forEach((step, i) => {
    const shown = view && i < view.revealed
    const block = el('div', 'step')
    block.dataset.shown = String(Boolean(shown))
    if (view && step === lastRevealed) block.dataset.latest = 'true'

    const header = el('div', 'step-head')
    header.append(el('span', 'step-index', String(i + 1)))
    const text = el('div', 'step-what')
    const title = el('p', 'step-title')
    title.append(el('span', 'step-who', step.who), document.createTextNode(` ${lowerFirst(step.title)}`))
    text.append(title)
    if (step.wait) text.append(el('p', 'step-detail', `O relógio da cadeia avança ${fmtDuration(step.wait)}.`))
    if (step.detail) text.append(el('p', 'step-detail', step.detail))
    header.append(text)
    block.append(header)

    const row = el('div', 'row')
    for (const column of columns) {
      const cell = renderCell(step, shown ? view.outcome[column.key].results[step.id] : null)
      cell.dataset.label = column.label
      row.append(cell)
    }
    block.append(row)
    tapes.append(block)
  })

  if (view && view.revealed >= current.steps.length) {
    const row = el('div', 'row row-verdicts')
    for (const column of columns) row.append(verdict(current, column, view.outcome[column.key]))
    tapes.append(row)
  }
}

const lowerFirst = (s) => s.charAt(0).toLowerCase() + s.slice(1)
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// ---- run ----------------------------------------------------------------------------------------

async function run() {
  const token = ++runToken
  const button = $('run')
  const scenario = current
  button.disabled = true
  button.textContent = 'Executando…'
  $('engine-error').hidden = true

  let outcome
  try {
    outcome = await runScenario(scenario)
  } catch (error) {
    console.error(error)
    $('engine-error').textContent = `A EVM não conseguiu executar o cenário: ${error.message}. Recarregue a página e tente de novo.`
    $('engine-error').hidden = false
    button.disabled = false
    button.textContent = 'Executar cenário'
    return
  }

  for (let revealed = 1; revealed <= scenario.steps.length; revealed++) {
    if (token !== runToken) return
    renderTapes({ outcome, revealed })
    if (revealed < scenario.steps.length) await sleep(STEP_MS)
  }
  if (token !== runToken) return
  button.disabled = false
  button.textContent = 'Executar de novo'
}

// ---- boot ---------------------------------------------------------------------------------------

$('policy').textContent =
  `Política usada nesta página: ${fmtEth(POLICY.ethLimit)} e ${fmtUsd(POLICY.tokenLimit)} por janela de ` +
  `${fmtDuration(POLICY.window)}, espera de ${fmtDuration(POLICY.delay)}, ${fmtDuration(POLICY.expeditedDelay)} ` +
  `com atestação de 2 de 3, veto de um signatário. Cada Safe é 2 de 3 e começa com ${fmtEth(INITIAL.eth)} e ` +
  `${fmtUsd(INITIAL.token)}.`

if (REPO_URL) {
  $('repo-anchor').href = REPO_URL
  $('repo-anchor').textContent = REPO_URL.replace('https://', '')
  $('repo-link').hidden = false
}

$('run').addEventListener('click', run)
select(current)
