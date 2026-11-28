# AegisSafeGuard

Um Guard para tesourarias em [Safe](https://safe.global) que confere o que cada transação **fez** com o cofre, em
vez de tentar adivinhar o que o calldata pretende. O que foge das regras só executa depois de uma espera, e um
signatário pode vetar.

Projeto do Hack Brasil 2026, trilha Cibersegurança.

**Demo no ar:** https://bbiangul.github.io/aegis-safe-guard/

**Vídeo (2 min 30 s):** https://bbiangul.github.io/aegis-safe-guard/video.html

## O problema

Um multisig confia no que os signatários assinam. Quando a interface mente, ou quando as chaves são roubadas, as
assinaturas continuam válidas e o Safe executa. Foi o padrão do caso Bybit em 2025: os signatários aprovaram o que
parecia uma transação comum e era um `delegatecall` que trocou a implementação do cofre.

Ferramentas que analisam a transação antes da assinatura dependem de entender o calldata e de estar no ar. O
AegisSafeGuard parte do outro lado: roda dentro da própria transação, compara o estado do Safe antes e depois e
reverte se o resultado não cabe nas regras. Não depende de detecção, rede, oráculo ou serviço.

## Como funciona

| Camada | O que faz | Do que depende |
|--------|-----------|----------------|
| 1. Invariantes | Depois de cada execução, a implementação, os donos, o quórum, os módulos, o Guard, o fallback handler e a própria política precisam estar iguais. A saída líquida de cada ativo cadastrado precisa caber num limite que se recompõe com o tempo. `delegatecall` (exceto um lote MultiSend analisado), aprovações e reembolsos de gás nunca são rotina. | De nada fora da cadeia |
| 2. Fila de espera | O que foge da camada 1 reverte, a menos que o Safe tenha agendado exatamente aquela ação `delay` antes. `vetoQuorum` signatários cancelam um agendamento. | De alguém observar o evento `ActionScheduled` |
| 3. Atestador (opcional) | Um conjunto k de n pode encurtar uma espera já iniciada para `expeditedDelay`, ou zerar o limite por até 24 h. Não aprova, não bloqueia para sempre e não move fundos. | De `IAttester` (ECDSA k de n em `ThresholdAttester`) |

Se o atestador cair ou for totalmente comprometido, o pior caso é esperar o prazo normal.

Os contratos estão em [`src/`](src): [`AegisSafeGuard.sol`](src/AegisSafeGuard.sol),
[`ThresholdAttester.sol`](src/ThresholdAttester.sol) e [`IAttester.sol`](src/IAttester.sol).

## A demo

A pasta [`web/`](web) é uma página estática que executa o **bytecode compilado** do Safe v1.4.1 e do Guard numa EVM
em JavaScript, dentro do navegador. Não há rede, carteira nem servidor.

Cada cenário é uma lista de entradas reproduzida, sem alteração, em dois mundos que só diferem na proteção
instalada. O Safe tem o mesmo endereço, os mesmos donos (2 de 3) e o mesmo saldo (1.000 ETH e 1.000.000 mUSD) nos
dois lados.

| Cenário | Safe sem Guard | Safe com AegisSafeGuard |
|---------|----------------|-------------------------|
| Pagamento de rotina | Paga 8 ETH e 30.000 mUSD | Paga o mesmo, sem espera |
| Assinatura às cegas (padrão Bybit) | Atacante leva 1.000 ETH | Transação revertida, nada sai |
| Chaves roubadas (2 de 3) | Ladrão leva 1.000 ETH | Ladrão leva 10 ETH, o limite da janela; o resto é vetado |
| Aprovação ilimitada | Atacante leva 1.000.000 mUSD | `approve` revertido, nada sai |
| Saque grande legítimo | 100 ETH pagos na hora | 100 ETH pagos após 10 min, com atestação (24 h sem ela) |

O sexto cenário mostra onde o Guard **não** protege: um permit ERC-1271 drena 1.000.000 mUSD de um Safe com Guard
e fallback handler padrão. O mesmo Safe sem fallback handler resiste.

Os resultados acima não estão escritos na página. Saem da execução dos contratos, e
[`web/test/scenarios.test.js`](web/test/scenarios.test.js) confere cada um.

## Rodar

Requer [Foundry](https://book.getfoundry.sh) e Node 20 ou mais novo.

```bash
forge test
```

```bash
cd web
npm install
npm run sync   # copia ABI e bytecode de out/ para a página
npm test       # roda os seis cenários sem interface
npm run dev    # abre a demo em http://localhost:5173
```

## Medições

Medidas neste repositório, com `forge test --isolate` (cada chamada vira uma transação):

| Transação | Sem Guard | Com Guard | Diferença |
|-----------|-----------|-----------|-----------|
| Transferência de ETH | 66.397 gás | 153.735 gás | +87.338 |
| Transferência de token | 73.170 gás | 156.430 gás | +83.260 |

```bash
forge test --isolate --match-test test_gasOverhead -vv
```

O custo vem de ler a configuração do Safe duas vezes por transação. O contexto entre os dois ganchos fica em
armazenamento transitório (EIP-1153), então o Guard precisa de uma rede com Cancun.

Testes e cobertura:

- 45 testes em Solidity contra os contratos reais do Safe v1.4.1. Três são propriedades com entradas aleatórias
  (256 casos cada por execução):
  - sem agendamento, o que sai do cofre em qualquer período não passa de `limite + limite × tempo / janela`, e uma
    transferência passa exatamente quando cabe no limite;
  - um lote MultiSend passa exatamente quando toda saída cabe no limite e não há aprovação;
  - nenhuma transação sem agendamento altera donos, quórum, módulos, Guard, fallback handler ou implementação.
- 13 testes em JavaScript sobre os cenários da demo.
- `forge coverage` reporta 100% de linhas, instruções, ramos e funções em `src/AegisSafeGuard.sol` e
  `src/ThresholdAttester.sol`.

```bash
forge coverage --report summary
```

Cobertura não prova ausência de falhas. Para checar se os testes realmente pegam erros, quebramos o Guard de
propósito, uma alteração por vez (limite, impressão digital da configuração, analisador de lotes, veto). Quatro
dessas quebras passaram despercebidas pelos testes novos na primeira rodada e viraram os testes
`test_budgetBoundary_isExact`, `test_singletonSwapToLookalike_isCaught` e a checagem direta do Safe em
`testFuzz_configNeverChangesWithoutSchedule`.

## Limites

- **Permits ERC-1271 contornam qualquer Guard.** Com o fallback handler padrão, assinaturas dos donos validam
  mensagens fora da cadeia. Quem tem as chaves assina um permit de um token que aceita assinatura de contrato e
  nunca envia uma transação pelo Safe. `forbidFallbackHandler` exige que o Safe não tenha handler. O teste
  `test_knownGap_erc1271PermitBypassesTheGuard` usa um token de teste; não foi testado contra tokens reais.
- **Só os ativos cadastrados têm limite** (até 16). Outros tokens, NFTs e posições em DeFi não.
- **Aprovações são detectadas por seletor** (`approve`, `increaseAllowance`, `setApprovalForAll`, `approve` do
  Permit2). Um token com função de aprovação fora do padrão não é pego.
- **Quem tem as chaves ainda leva o limite**, uma vez por janela.
- **Com todas as chaves comprometidas, o Guard só atrasa.** O ladrão que agenda uma drenagem só é parado se um
  signatário vetar a tempo. Com `vetoQuorum = 1`, um único signatário hostil também pode bloquear toda ação fora
  das regras, inclusive a própria remoção.
- **Módulos do Safe 1.4.1 não passam por Guards.** Habilitar um módulo muda a configuração e exige a espera; um
  módulo habilitado antes do Guard não é contido.
- **Sem auditoria.** É um protótipo. Não proteja fundos reais com ele.

Não afirmamos que o Guard teria impedido um incidente específico. O teste e o cenário “assinatura às cegas”
reproduzem o formato do ataque num Safe nosso, não as condições do caso real.

## Origem do código e licenças

- **Guard, atestador, testes e demo** foram escritos durante o Hack Brasil 2026. A primeira versão do Guard foi
  publicada em 19/11/2026 no branch `feat/safe-guard` de
  [bbiangul/Aegis-Network](https://github.com/bbiangul/Aegis-Network/tree/feat/safe-guard) (commit `b8f4712`) e
  copiada para cá sem histórico. Nenhum outro código daquele repositório foi usado. Licença MIT, em
  [`LICENSE`](LICENSE).
- **Safe v1.4.1**, em [`lib/safe-smart-account`](lib/safe-smart-account): contratos de
  [safe-global/safe-smart-account](https://github.com/safe-global/safe-smart-account), tag `v1.4.1` (commit
  `bf943f8`), sem as pastas `test` e `examples`. Licença LGPL-3.0, mantida na pasta. Usados nos testes e na demo;
  o Guard não os importa.
- **forge-std v1.14.0**, em [`lib/forge-std`](lib/forge-std): biblioteca de testes do Foundry, MIT ou Apache-2.0.
- **Dependências da demo** (`viem`, `@ethereumjs/*`, `vite`): instaladas pelo npm, listadas em
  [`web/package.json`](web/package.json).
