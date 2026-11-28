// Copies ABI + creation bytecode of the contracts the demo deploys from Foundry's `out/` into the web app.
// Run `forge build` first. The output file is generated and not committed.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

const contracts = {
  Safe: 'Safe.sol/Safe.json',
  SafeProxyFactory: 'SafeProxyFactory.sol/SafeProxyFactory.json',
  CompatibilityFallbackHandler: 'CompatibilityFallbackHandler.sol/CompatibilityFallbackHandler.json',
  MultiSendCallOnly: 'MultiSendCallOnly.sol/MultiSendCallOnly.json',
  AegisSafeGuard: 'AegisSafeGuard.sol/AegisSafeGuard.json',
  ThresholdAttester: 'ThresholdAttester.sol/ThresholdAttester.json',
  MockToken: 'Mocks.sol/MockToken.json',
  SingletonSwapper: 'Mocks.sol/SingletonSwapper.json',
  Backdoor: 'Mocks.sol/Backdoor.json',
}

const artifacts = {}
for (const [name, path] of Object.entries(contracts)) {
  const json = JSON.parse(readFileSync(resolve(root, 'out', path), 'utf8'))
  if (!json.bytecode?.object || json.bytecode.object === '0x') throw new Error(`${name}: no bytecode in out/${path}`)
  artifacts[name] = { abi: json.abi, bytecode: json.bytecode.object }
}

const target = resolve(root, 'web/src/artifacts.json')
mkdirSync(dirname(target), { recursive: true })
writeFileSync(target, JSON.stringify(artifacts))
console.log(`wrote ${Object.keys(artifacts).length} artifacts to web/src/artifacts.json`)
