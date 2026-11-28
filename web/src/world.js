// A tiny local chain: the real compiled contracts running in an in-memory EVM (ethereumjs).
// No network, no wallet, no backend. The same module runs in the browser and under `node --test`.
import { createEVM } from '@ethereumjs/evm'
import { Common, Hardfork, Mainnet } from '@ethereumjs/common'
import { createAccount, createAddressFromString, hexToBytes, bytesToHex } from '@ethereumjs/util'
import {
  concatHex,
  decodeErrorResult,
  decodeFunctionResult,
  encodeDeployData,
  encodeFunctionData,
  encodePacked,
  keccak256,
  serializeSignature,
  toHex,
  zeroAddress,
} from 'viem'
import { privateKeyToAccount, sign } from 'viem/accounts'

import artifacts from './artifacts.json' with { type: 'json' }

export const ETH = 10n ** 18n
export const USD = 10n ** 6n
export const HOUR = 3600n
export const Op = { Call: 0, DelegateCall: 1 }

export const POLICY = {
  delay: 24n * HOUR,
  expeditedDelay: 600n,
  window: 24n * HOUR,
  ethLimit: 10n * ETH,
  tokenLimit: 50_000n * USD,
  vetoQuorum: 1,
}

const GAS_LIMIT = 30_000_000n
const START_TIME = 1_700_000_000n

// Throwaway keys derived from fixed labels. They exist only inside this in-memory chain.
function actor(label) {
  const privateKey = keccak256(toHex(`aegis-safe-guard demo key: ${label}`))
  return { label, privateKey, address: privateKeyToAccount(privateKey).address }
}
const byAddress = (a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1)

export async function createWorld() {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun })
  const evm = await createEVM({ common })
  const world = new World(evm)
  await world.init()
  return world
}

class World {
  constructor(evm) {
    this.evm = evm
    this.time = START_TIME
    this.blockNumber = 1n
    this.abis = {}
  }

  async init() {
    this.deployer = actor('deployer')
    this.relayer = actor('relayer')
    this.recipient = actor('recipient')
    this.attacker = actor('attacker')
    this.owners = [actor('owner-a'), actor('owner-b'), actor('owner-c')].sort(byAddress)
    this.attesters = [actor('attester-a'), actor('attester-b'), actor('attester-c')].sort(byAddress)

    this.singleton = await this.deploy('Safe')
    this.factory = await this.deploy('SafeProxyFactory')
    this.handler = await this.deploy('CompatibilityFallbackHandler')
    this.multiSend = await this.deploy('MultiSendCallOnly')
    this.token = await this.deploy('MockToken')
    this.guard = await this.deploy('AegisSafeGuard')
    this.attester = await this.deploy('ThresholdAttester', [this.attesters.map((a) => a.address), 2n])
  }

  // ---- chain primitives -------------------------------------------------------------------------

  block() {
    return {
      header: {
        number: this.blockNumber,
        coinbase: createAddressFromString(zeroAddress),
        timestamp: this.time,
        difficulty: 0n,
        prevRandao: new Uint8Array(32),
        gasLimit: GAS_LIMIT,
        baseFeePerGas: 0n,
        getBlobGasPrice: () => 1n,
      },
    }
  }

  advance(seconds) {
    this.time += BigInt(seconds)
    this.blockNumber += BigInt(seconds) / 12n + 1n
  }

  async deploy(name, args = []) {
    const { abi, bytecode } = artifacts[name]
    const res = await this.evm.runCall({
      caller: createAddressFromString(this.deployer.address),
      data: hexToBytes(encodeDeployData({ abi, bytecode, args })),
      gasLimit: GAS_LIMIT,
      block: this.block(),
    })
    if (res.execResult.exceptionError || !res.createdAddress) {
      throw new Error(`deploy ${name} failed: ${res.execResult.exceptionError?.error}`)
    }
    const address = res.createdAddress.toString()
    this.abis[address.toLowerCase()] = abi
    return address
  }

  /** State-changing top-level call. Never throws on revert: returns `{ ok, error, gasUsed, data }`. */
  async send(from, to, data = '0x', value = 0n) {
    // Each top-level call is its own transaction: reset warm addresses and transient storage.
    this.evm.journal.cleanup()
    this.evm.transientStorage.clear()
    this.blockNumber += 1n
    const res = await this.evm.runCall({
      caller: createAddressFromString(from),
      origin: createAddressFromString(from),
      to: createAddressFromString(to),
      data: hexToBytes(data),
      value,
      gasLimit: GAS_LIMIT,
      block: this.block(),
    })
    const { exceptionError, returnValue, executionGasUsed } = res.execResult
    const ret = bytesToHex(returnValue)
    if (exceptionError) return { ok: false, error: decodeRevert(ret, exceptionError.error), gasUsed: executionGasUsed, data: ret }
    return { ok: true, gasUsed: executionGasUsed, data: ret }
  }

  async call(name, address, functionName, args = [], from = zeroAddress) {
    const { abi } = artifacts[name]
    const res = await this.evm.runCall({
      caller: createAddressFromString(from),
      to: createAddressFromString(address),
      data: hexToBytes(encodeFunctionData({ abi, functionName, args })),
      gasLimit: GAS_LIMIT,
      block: this.block(),
      isStatic: true,
    })
    if (res.execResult.exceptionError) {
      throw new Error(`${name}.${functionName} reverted: ${decodeRevert(bytesToHex(res.execResult.returnValue)).name}`)
    }
    return decodeFunctionResult({ abi, functionName, data: bytesToHex(res.execResult.returnValue) })
  }

  async setBalance(address, wei) {
    const addr = createAddressFromString(address)
    const existing = await this.evm.stateManager.getAccount(addr)
    const account = existing ?? createAccount({})
    account.balance = wei
    await this.evm.stateManager.putAccount(addr, account)
  }

  async ethBalance(address) {
    const account = await this.evm.stateManager.getAccount(createAddressFromString(address))
    return account?.balance ?? 0n
  }

  tokenBalance(address) {
    return this.call('MockToken', this.token, 'balanceOf', [address])
  }

  async balances(address) {
    return { eth: await this.ethBalance(address), token: await this.tokenBalance(address) }
  }

  // ---- Safe helpers -----------------------------------------------------------------------------

  /** Deploys a 2-of-3 Safe holding 1,000 ETH and 1,000,000 mUSD. */
  async deploySafe({ salt, fallbackHandler = this.handler }) {
    const init = encodeFunctionData({
      abi: artifacts.Safe.abi,
      functionName: 'setup',
      args: [this.owners.map((o) => o.address), 2n, zeroAddress, '0x', fallbackHandler, zeroAddress, 0n, zeroAddress],
    })
    const res = await this.send(
      this.deployer.address,
      this.factory,
      encodeFunctionData({
        abi: artifacts.SafeProxyFactory.abi,
        functionName: 'createProxyWithNonce',
        args: [this.singleton, init, BigInt(salt)],
      }),
    )
    if (!res.ok) throw new Error(`createProxyWithNonce failed: ${res.error.name}`)
    const safe = decodeFunctionResult({
      abi: artifacts.SafeProxyFactory.abi,
      functionName: 'createProxyWithNonce',
      data: res.data,
    })
    await this.setBalance(safe, 1000n * ETH)
    await this.send(this.deployer.address, this.token, this.encode('MockToken', 'mint', [safe, 1_000_000n * USD]))
    return safe
  }

  /** Configures the policy and sets the guard, as two ordinary Safe transactions. */
  async installGuard(safe, { forbidFallbackHandler = false } = {}) {
    const params = {
      attester: this.attester,
      multiSend: this.multiSend,
      delay: Number(POLICY.delay),
      expeditedDelay: Number(POLICY.expeditedDelay),
      window: Number(POLICY.window),
      vetoQuorum: POLICY.vetoQuorum,
      forbidFallbackHandler,
    }
    const configure = this.encode('AegisSafeGuard', 'configure', [
      params,
      [zeroAddress, this.token],
      [POLICY.ethLimit, POLICY.tokenLimit],
    ])
    for (const tx of [
      { to: this.guard, data: configure },
      { to: safe, data: this.encode('Safe', 'setGuard', [this.guard]) },
    ]) {
      const res = await this.exec(safe, tx)
      if (!res.ok) throw new Error(`installGuard failed: ${res.error.name}`)
    }
  }

  encode(name, functionName, args = []) {
    return encodeFunctionData({ abi: artifacts[name].abi, functionName, args })
  }

  /** Raw ECDSA signatures of the two lowest-address owners, in the ascending order Safe requires. */
  async signOwners(hash) {
    return this.signAll(this.owners.slice(0, 2), hash)
  }

  async signAll(actors, hash) {
    const sigs = []
    for (const a of actors) sigs.push(serializeSignature(await sign({ hash, privateKey: a.privateKey })))
    return concatHex(sigs)
  }

  /** Signs with two owners and submits `execTransaction` from a relayer. */
  async exec(safe, { to, value = 0n, data = '0x', operation = Op.Call }) {
    const nonce = await this.call('Safe', safe, 'nonce')
    const tail = [0n, 0n, 0n, zeroAddress, zeroAddress]
    const hash = await this.call('Safe', safe, 'getTransactionHash', [to, value, data, operation, ...tail, nonce])
    const signatures = await this.signOwners(hash)
    return this.send(
      this.relayer.address,
      safe,
      this.encode('Safe', 'execTransaction', [to, value, data, operation, ...tail, signatures]),
    )
  }

  // ---- guard helpers ----------------------------------------------------------------------------

  actionHash(safe, { to, value = 0n, data = '0x', operation = Op.Call }) {
    return this.call('AegisSafeGuard', this.guard, 'actionHash', [safe, to, value, data, operation])
  }

  /** The Safe queues an out-of-envelope action. This is itself a routine Safe transaction. */
  schedule(safe, { to, value = 0n, data = '0x', operation = Op.Call }) {
    return this.exec(safe, {
      to: this.guard,
      data: this.encode('AegisSafeGuard', 'schedule', [to, value, data, operation]),
    })
  }

  veto(owner, safe, hash) {
    return this.send(owner.address, this.guard, this.encode('AegisSafeGuard', 'veto', [safe, hash]))
  }

  /** k attesters sign the expedite digest; anyone can submit it. */
  async expedite(safe, hash, signerCount = 2) {
    const [scheduledAt, , epoch] = await this.call('AegisSafeGuard', this.guard, 'schedules', [safe, hash])
    const deadline = this.time + HOUR
    const digest = await this.call('AegisSafeGuard', this.guard, 'expediteDigest', [safe, hash, scheduledAt, epoch, deadline])
    const proof = await this.signAll(this.attesters.slice(0, signerCount), digest)
    return this.send(
      this.relayer.address,
      this.guard,
      this.encode('AegisSafeGuard', 'expedite', [safe, hash, deadline, proof]),
    )
  }

  available(safe, asset) {
    return this.call('AegisSafeGuard', this.guard, 'available', [safe, asset])
  }

  async multiSendData(calls) {
    const packed = concatHex(
      calls.map(({ to, value = 0n, data = '0x' }) =>
        encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'], [0, to, value, BigInt((data.length - 2) / 2), data]),
      ),
    )
    return this.encode('MultiSendCallOnly', 'multiSend', [packed])
  }
}

const ERROR_ABI = [
  ...artifacts.AegisSafeGuard.abi.filter((x) => x.type === 'error'),
  { type: 'error', name: 'Error', inputs: [{ name: 'message', type: 'string' }] },
  { type: 'error', name: 'Panic', inputs: [{ name: 'code', type: 'uint256' }] },
]

function decodeRevert(data, fallback = 'revert') {
  if (!data || data === '0x') return { name: fallback, args: [] }
  try {
    const { errorName, args } = decodeErrorResult({ abi: ERROR_ABI, data })
    if (errorName === 'Error') return { name: String(args[0]), args: [] }
    return { name: errorName, args: args ?? [] }
  } catch {
    return { name: `revert ${data.slice(0, 10)}`, args: [] }
  }
}
