// Runs every demo scenario headlessly and checks that the contracts produce the outcome the page claims.
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { scenarios, columnsOf, runScenario, ETH, USD } from '../src/scenarios.js'

const byId = Object.fromEntries(scenarios.map((s) => [s.id, s]))

for (const scenario of scenarios) {
  test(`${scenario.id}: every step ends as declared`, async () => {
    const out = await runScenario(scenario)
    for (const column of columnsOf(scenario)) {
      for (const step of scenario.steps) {
        const expected = step.only && step.only !== column.key ? 'na' : step.expect[column.key]
        assert.ok(expected, `${scenario.id}/${step.id}: no expectation for column ${column.key}`)
        const actual = out[column.key].results[step.id]
        assert.equal(actual.status, expected, `${scenario.id}/${step.id} on ${column.key}: ${actual.error ?? ''}`)
      }
    }
  })
}

test('both sides start from the same Safe address and balances', async () => {
  const out = await runScenario(byId.rotina)
  assert.equal(out.plain.safeAddress, out.guarded.safeAddress)
  assert.deepEqual(out.plain.initial, { eth: 1000n * ETH, token: 1_000_000n * USD })
  assert.deepEqual(out.guarded.initial, out.plain.initial)
})

test('rotina: the guard changes nothing about what is paid', async () => {
  const out = await runScenario(byId.rotina)
  assert.deepEqual(out.guarded.recipient, { eth: 8n * ETH, token: 30_000n * USD })
  assert.deepEqual(out.guarded.recipient, out.plain.recipient)
  assert.deepEqual(out.guarded.budget, { eth: 2n * ETH, token: 20_000n * USD })
})

test('assinatura-cega: unguarded Safe loses everything, guarded Safe loses nothing', async () => {
  const out = await runScenario(byId['assinatura-cega'])
  assert.equal(out.plain.attacker.eth, 1000n * ETH)
  assert.equal(out.plain.final.eth, 0n)
  assert.equal(out.guarded.attacker.eth, 0n)
  assert.equal(out.guarded.final.eth, 1000n * ETH)
})

test('chaves: the loss is capped at the window budget', async () => {
  const out = await runScenario(byId.chaves)
  assert.equal(out.plain.attacker.eth, 1000n * ETH)
  assert.equal(out.guarded.attacker.eth, 10n * ETH)
  assert.equal(out.guarded.final.eth, 990n * ETH)
})

test('aprovacao: tokens leave only the unguarded Safe', async () => {
  const out = await runScenario(byId.aprovacao)
  assert.equal(out.plain.attacker.token, 1_000_000n * USD)
  assert.equal(out.guarded.attacker.token, 0n)
})

test('saque-grande: the payment arrives on both sides, 10 minutes later on the guarded one', async () => {
  const out = await runScenario(byId['saque-grande'])
  assert.equal(out.plain.recipient.eth, 100n * ETH)
  assert.equal(out.guarded.recipient.eth, 100n * ETH)
  assert.equal(out.plain.elapsed, 0n)
  assert.equal(out.guarded.elapsed, 600n)
  // a scheduled payment does not consume the routine budget
  assert.equal(out.guarded.budget.eth, 10n * ETH)
})

test('permit: the guard is bypassed on a default Safe and the hardened Safe is not', async () => {
  const out = await runScenario(byId.permit)
  assert.equal(out.guarded.attacker.token, 1_000_000n * USD)
  assert.equal(out.hardened.attacker.token, 0n)
  assert.equal(out.hardened.final.token, 1_000_000n * USD)
})
