# Acesso Remoto ON

Software para Windows de acesso remoto entre dois computadores, no estilo
AnyDesk/TeamViewer (projeto independente, sem relação com essas marcas):
cada instalação gera o **seu próprio código** de 9 dígitos, o parceiro digita
o código + senha, e a sessão só começa com **aceite visível** — ou, se o dono
ligar, com a **senha de acesso automático** definida por ele.

Use somente em computadores seus ou de pessoas que autorizaram o acesso.
Compartilhe código e senha apenas com pessoas de confiança.

## Como usar nos dois PCs

1. Abra o **Acesso Remoto ON** nos dois computadores. Cada um mostra o seu
   código (ex.: `123 456 789`) e uma senha de sessão temporária.
2. Quem vai ser acessado passa o código e a senha para quem vai controlar.
3. Quem controla digita o código do parceiro, escolhe o tipo de senha,
   digita a senha e clica em **Conectar**.
4. **Senha de sessão:** aparece um pedido na tela do parceiro, que clica em
   **Aceitar acesso** (o pedido expira em 60 segundos).
   **Acesso automático:** se estiver ligado lá e a senha estiver certa,
   conecta direto, com aviso visível e registro da conexão.
5. O software tem três abas: **Início** (seu código, senhas e conectar),
   **Tela remota** (a tela do outro computador abre dentro desta aba do
   próprio software, sem janela separada — com tela cheia, qualidade,
   monitor, chat e controles da sessão) e **Transferência de arquivos**.
   Trocar de aba não interrompe a sessão nem a transferência. Durante a
   sessão há faixa vermelha de sessão ativa nos dois lados e botão
   **Desconectar** sempre acessível.
6. **Favoritos:** salve nome + código do outro PC e **clique no favorito
   para conectar direto**. Se marcar "salvar a senha de acesso
   automático", ela fica **criptografada neste PC** e entra direto; sem
   senha salva, o programa pede a senha num modal rápido e já conecta.
   Dá para editar/excluir cada favorito, e as sessões recentes também
   reconectam com um clique. Favoritos e recentes persistem entre
   aberturas do programa.

## Acesso automático (desacompanhado)

- Vem **desligado por padrão** e **não existe senha de fábrica**.
- Para ativar: em "Acesso automático", defina uma senha forte (mínimo de
  8 caracteres), clique em **Salvar senha** e ligue o interruptor. A tela
  inicial mostra claramente se está **LIGADO** ou **DESLIGADO**.
- A senha é guardada somente como **hash scrypt com salt**, dentro dos
  dados criptografados do programa — nunca em texto puro, nunca em log e
  nunca no repositório.
- Senha errada é recusada com limite de tentativas pensado para não
  bloquear o dono: conta **1 tentativa por pedido de conexão** (reenvios,
  reconexões e cliques repetidos do mesmo pedido não contam), separado
  por código de quem pede, falhas antigas expiram em 15 minutos e o
  acerto zera o contador. Só após 5 senhas erradas seguidas há espera
  progressiva (30s, 60s, 120s, até 5min), com mensagem clara de
  "tentativa X de 5" / "aguarde Z segundos". Acesso automático desligado
  ou sem senha definida não conta como tentativa errada.
- Mesmo no acesso automático há faixa visível de sessão ativa, notificação
  com o código de quem conectou, botão de desconectar/revogar controle e
  registro local das conexões (data/hora, código remoto, manual/automático).
- Para desativar: desligue o interruptor a qualquer momento. Para trocar a
  senha, digite a nova e clique em **Salvar senha** de novo.

## Dados de conexão criptografados

Código próprio, senha de sessão, configurações, favoritos (com a senha
somente se você marcar salvar), recentes e o hash da senha de acesso
automático ficam na **pasta de dados do usuário** do Windows, gravados
**criptografados**: no Windows usa a proteção do sistema ligada à sua
conta (DPAPI, via `safeStorage` do Electron); se ela não estiver
disponível, usa AES-256-GCM com chave separada do arquivo de dados.
Copiar só o arquivo de configuração não revela senhas. Dados antigos em
texto puro são migrados e regravados criptografados na primeira abertura
da versão nova. Como os dados ficam na pasta do usuário (não na pasta do
programa), **código, senhas e favoritos sobrevivem a atualização e
reinstalação por cima**.

## Transferência de arquivos (até 1 GB por arquivo)

Na aba **Transferência de arquivos** há um gerenciador de **dois
painéis**, estilo AnyDesk: à esquerda, **Meu computador**; à direita,
**Computador remoto**. Nos dois dá para navegar pelas pastas (unidades,
voltar, subir um nível, pasta do usuário, atualizar e caminho digitado),
com nome, tamanho e data — pastas primeiro e listagem paginada para
pasta enorme não travar. Durante a sessão:

- Selecione arquivo(s) no painel da esquerda (Ctrl = vários) e clique
  **Enviar →**: vão para a **pasta aberta no painel remoto**. Selecione
  no painel da direita e clique **← Receber**: vêm para a **pasta
  aberta neste PC**. Clique duplo numa pasta abre; num arquivo,
  envia/recebe. Se preferir, troque o destino para a **pasta padrão**
  (`Downloads/Acesso Remoto ON`) no seletor acima dos painéis.
- Também continua valendo arrastar arquivos para a área indicada ou
  selecionar vários de uma vez pelo botão; eles entram numa fila e são
  transferidos um por vez, **até 1 GB por arquivo** (acima disso é
  recusado antes de enviar, com aviso claro).
- No painel remoto é só **ver, enviar e receber**: não há apagar,
  renomear nem executar arquivo do outro PC nesta versão. Pasta sem
  permissão mostra erro claro, e a listagem só acontece com sessão
  ativa/autorizada e a permissão de arquivos ligada — desligada, o
  painel remoto mostra o aviso e nada é listado nem transferido. Quem
  está sendo navegado vê um indicador visível com botão Desconectar.
- **Sem autorização por arquivo:** como a sessão remota já foi autorizada
  (aceite manual ou senha de acesso automático), a transferência roda
  **em segundo plano** — selecionar/arrastar já envia, sem bloquear a aba
  Tela remota nem o controle, e quem recebe **não precisa confirmar cada
  arquivo**. O progresso aparece no selo da aba, numa faixa discreta de
  atividade (com botão cancelar) e na lista da aba, nos dois lados.
- Quem recebe grava direto na **pasta aberta no painel de destino**
  (ou na pasta padrão configurada, se esse modo for escolhido), sem
  diálogo "Salvar como" a cada arquivo e **sem sobrescrever** arquivo
  existente (o novo vira `arquivo (1).ext`). Ao concluir, o painel da
  pasta de destino é atualizado.
- Salvaguardas que continuam: só transfere com **sessão ativa e
  autorizada** e com a permissão "permitir transferência de arquivos" do
  host ligada (desligada, recusa com aviso); indicador visível nos dois
  lados com cancelar; e **registro local** de cada transferência (nome,
  tamanho, direção, código remoto, data/hora) na aba de arquivos. Fora
  de sessão autorizada, nada transfere.
- A transferência vai em pedaços de 64 KB com controle de fluxo: o arquivo
  inteiro nunca fica na memória, nem no envio nem no recebimento (gravação
  em disco em fluxo, num arquivo temporário `.parcial`).
- Barra de progresso com %, velocidade e tempo restante, e
  **pausar/retomar/cancelar dos dois lados**.
- No fim, tamanho e integridade (SHA-256) são conferidos nos dois PCs;
  só então o `.parcial` vira o arquivo final. Cancelar, erro ou queda da
  sessão apaga o parcial — nada fica pela metade parecendo completo.

## Permissões e funções da sessão

Nas configurações você controla: permitir controle de mouse/teclado,
transferência de arquivos, sincronização de clipboard, qualidade da
transmissão e o **encerramento nos dois PCs**. A opção **"Encerrar
também no PC controlado quando quem conectou encerrar"** vem **ligada
por padrão**: ao clicar em **Desconectar**, quem conectou avisa o outro
computador, que encerra a sessão por completo na hora — para de
compartilhar a tela, fecha os canais de controle/mouse, cancela
transferências em andamento (apagando o arquivo parcial), some a faixa
de sessão ativa e os dois voltam ao início, prontos para nova conexão,
com o encerramento registrado na Atividade dos dois lados. Vale também
no sentido contrário (o PC controlado encerra, quem conectou fecha a
aba Tela remota e volta ao início) e quando o programa do outro lado é
fechado ou a conexão cai — nada de sessão fantasma. Se você desligar a
opção, o Desconectar fecha só neste PC, sem o aviso de encerramento
sincronizado ao parceiro. A qualidade (**Automática**, **720p** ou **480p**, trocável durante a
sessão sem reconectar). O controle usa coordenadas
normalizadas mapeadas para a resolução e escala (DPI) reais do monitor
compartilhado. Reiniciar o PC remoto exige confirmação explícita dos dois
lados. Não há modo oculto nem inicialização silenciosa.

## Gerar o executável pelo GitHub

1. Crie um repositório (sugestão: `acesso-remoto-on`, pode ser privado).
2. Suba todos os arquivos deste projeto, **incluindo a pasta oculta
   `.github`**, por push ou upload pelo site.
3. Abra a aba **Actions**: o fluxo **Build Acesso Remoto ON (Windows .exe)**
   roda os testes e gera o executável.
4. Baixe o artefato **Acesso-Remoto-ON-Windows** — dentro está o
   **instalador** `Acesso-Remoto-ON-Setup-1.6.4.exe` (não é portátil).
5. Rode o Setup **nos dois PCs**: assistente de instalação em português
   e **em tema preto**, com escolha da pasta, atalho na área de trabalho
   e no menu Iniciar, instalação por usuário (sem exigir administrador)
   e desinstalador no Painel de Controle / Configurações do Windows.
   Na primeira vez o SmartScreen pode avisar que o app não é assinado:
   **Mais informações → Executar assim mesmo**.
6. Para atualizar, rode o Setup novo por cima: código, senhas e favoritos
   criptografados são mantidos. Para remover, desinstale pelo Painel de
   Controle; os dados do usuário são preservados na desinstalação.

## Rodar localmente (desenvolvimento)

Requer Node.js 20+.

```powershell
npm install
npm test
npm start
npm run dist   # gera dist/Acesso-Remoto-ON-Setup-1.6.4.exe (instalador NSIS)
```

## Como funciona por dentro

- App Electron único (host + visualizador), interface em pt-BR.
- Conexão WebRTC com sinalização PeerJS (broker público `0.peerjs.com`,
  ID derivado do código com prefixo próprio) e STUN público.
- Senha de sessão: desafio com nonce e prova em hash SHA-256 — a senha não
  trafega. Senha de acesso automático: trafega somente dentro do canal de
  dados criptografado do WebRTC e é conferida contra o hash scrypt no
  processo principal do PC acessado.
- Tela via captura de desktop do Electron (máximo 720p30) com **controle
  de fluxo adaptativo**: a transmissão **começa leve** (480p, 15 fps,
  ~350 kbps) para a navegação responder na hora e o ping ficar estável,
  e a qualidade só sobe com ping/perda bons sustentados. A cada meio
  segundo o programa lê as estatísticas reais da conexão (perda de
  pacotes, latência e sua tendência, jitter, banda disponível, frames
  descartados) e ajusta resolução/bitrate/fps numa escada 480p↔720p —
  desce na hora quando o ping sobe, antes de travar. Tetos:
  **480p** = 854×480, até ~900 kbps; **720p** = 1280×720, até ~2 Mbps.
  O bitrate usa no máximo 70% da banda medida, deixando margem para
  mouse, teclado e arquivos no mesmo uplink. A barra da sessão mostra
  a qualidade efetiva medida (resolução/fps/bitrate reais).
- **Minimizar no PC controlado:** ao conectar, a janela minimiza neste
  PC (opção em Permissões, ligada por padrão) — área de trabalho livre
  e transmissão mais leve. Restaure pela barra de tarefas a qualquer
  momento; ao encerrar a sessão a janela volta sozinha. Quem conecta
  nunca minimiza.
- **Mouse rápido:** movimentos são coalescidos por frame de animação
  (só a posição mais recente, sem fila de eventos velhos) e vão por um
  canal de dados sem ordem, com sequência que descarta movimento
  atrasado; cliques, roda e teclado vão pelo canal confiável, em ordem,
  com a posição final dentro da mensagem — clique não se perde nem
  chega antes do movimento final. O cursor na tela de quem controla é
  local e imediato, sem esperar o vídeo voltar.
- Mouse/teclado injetados com `@nut-tree-fork/nut-js`, carregado sob demanda
  (se o binário nativo falhar, o app avisa e o restante continua funcionando).

## Compatibilidade com Windows 7, 8, 8.1, 10 e 11

| Windows | Suporte |
|---|---|
| 7 SP1 (64 bits) | ✅ instalador e programa |
| 8 / 8.1 (64 bits) | ✅ instalador e programa |
| 10 (64 bits) | ✅ instalador e programa |
| 11 (64 bits) | ✅ instalador e programa |
| Qualquer Windows 32 bits | ❌ fora desta versão (só x64) |

Para isso o programa usa **Electron 22.3.27** — a última linha do Electron
que ainda roda no Windows 7/8/8.1 (a 23+ abandonou esses sistemas) — com
electron-builder 24 e instalador NSIS compatível com o Windows 7.
**Aviso honesto:** o Electron 22 é antigo e o Chromium dele não recebe
mais atualizações de segurança; é o preço de suportar Windows 7/8. No
Windows 10/11 o programa funciona igual. O controle de mouse/teclado usa
o módulo nativo do nut-js (pré-compilado N-API, carregado sob demanda):
se ele falhar num PC específico, o app avisa e o restante (tela, chat,
arquivos) continua funcionando.

## Limitações honestas

- **NAT simétrico / redes muito fechadas:** a conexão usa STUN + os
  servidores TURN públicos padrão do PeerJS como relay de reserva.
  Redes corporativas muito fechadas ainda podem bloquear; para uso
  profissional, um TURN próprio é o caminho.
- **Ctrl+Alt+Del, tela de logon e prompts UAC:** não acessíveis nesta
  versão (exigiriam um serviço do Windows). Por isso essas funções não
  aparecem na interface.
- **Wake-on-LAN:** não incluído nesta versão.
- O executável não é assinado digitalmente (SmartScreen/antivírus podem
  alertar). Distribuir sem alerta exige certificado de assinatura de código.
- Qualidade e latência dependem do upload de quem compartilha a tela;
  em internet muito fraca o adaptativo mantém o vídeo fluido em 480p,
  mas não cria banda que não existe.


## Correção 1.6.2 — auditoria da tela preta

A 1.6.1 não resolveu no teste real, então o caminho da tela foi
auditado da v1.0.0 até a versão atual e simplificado:

- **TURN restaurado:** desde a v1 a configuração ICE própria só tinha
  STUN e sobrescrevia o padrão do PeerJS (que inclui TURN). Sem relay,
  em NAT simétrico/firewall o canal de dados pode conectar e a mídia
  nunca — sessão conectada, tela preta.
- **Sem forçar codec:** removidos o `sdpTransform` e o
  `setCodecPreferences` que punham VP9/H264 na frente; volta a
  negociação simples padrão do Chromium (VP8 primeiro), como na v1.
- **Adaptativo sem derrubar a mídia:** parâmetros do sender só são
  aplicados depois que frames reais já fluem, e só com campos mínimos.
- **Mouse não morre sem imagem:** usa o tamanho do monitor remoto
  informado no aceite enquanto o vídeo não tem dimensões; o aviso
  sobre o vídeo não intercepta mais o mouse.
- **Diagnóstico na Atividade:** cada etapa da mídia (captura, chamada,
  ICE, stream, primeiros frames, codec e caminho host/srflx/relay) é
  registrada com o tempo decorrido. No PC controlado, uma prévia local
  no canto da aba Tela remota prova se a captura está viva.
- Janela sem throttling de fundo, para captura/timers não pausarem
  com a janela coberta ou minimizada no PC controlado.

## Correção 1.6.3 — "sem resposta do parceiro"

No teste da 1.6.2 a conexão passou a cair no genérico "sem resposta
do parceiro". A causa estava no prazo: um timeout único de 30s
cobria abrir o canal, conferir a senha **e** o aceite — mas o PC
controlado dá 60s para o dono aceitar. Canal lento (relay/TURN) +
aceite normal estourava os 30s, o visualizador fechava a conexão no
meio do pedido e culpava o parceiro. Correções:

- **Conexão por etapas**, cada uma com prazo e mensagem próprios:
  abrir o canal (20s + nova tentativa de 45s, ICE novo), resposta
  ao pedido (15s), aceite (75s, mais que os 60s do host) e acesso
  automático (30s). O erro diz a etapa real: código offline, canal
  ICE/relay que não abriu, parceiro que não respondeu ou aceite que
  expirou — nada de mensagem genérica.
- **Config padrão do PeerJS sem sobrescrever:** o app não passa mais
  `config`/`iceServers` próprios; vale o padrão da biblioteca
  (STUN + TURN/relay + unified-plan), que é o caminho provado.
- **Registro detalhado na Atividade dos dois lados:** pedido
  enviado/recebido, ICE do canal, canal aberto, senha conferida,
  aguardando aceite, aceite enviado — uma foto do log mostra onde
  parou. Pedido cancelado pelo visualizador fecha o modal de aceite
  no host, sem sessão fantasma.

## Correção 1.6.4 — tela aparecia, travava e o ping explodia

No teste da 1.6.3 a tela do parceiro passou a aparecer, mas travava
logo em seguida, sem dar para navegar, com o ping explodindo. Causa
reproduzida em simulação da fila do uplink: a sessão começava no teto
(720p30, 2,5 Mbps) e o limite do encoder só era aplicado depois dos
primeiros frames — nos primeiros segundos o vídeo livre enchia a fila
do uplink/relay (ping de segundos num uplink de 1 Mbps) e a fila
demorava a drenar. Correções:

- **Começa leve e sobe devagar:** primeiro degrau 480p/15 fps/350 kbps
  com o teto aplicado assim que a chamada nasce; qualidade sobe um
  degrau por vez só com rede boa sustentada, tetos menores
  (480p ~900 kbps, 720p ~2 Mbps) e bitrate a no máximo 70% da banda
  medida, com subida limitada a +25% por amostra.
- **Corta antes de travar:** ping subindo rápido (fila enchendo),
  perda ou jitter cortam bitrate/fps na hora; ping/perda críticos
  voltam ao mínimo imediatamente. Amostragem a cada 500 ms.
- **Mouse limitado a 30 envios/s** (coalescido, sem fila) e
  **transferência de arquivos sem competir com o vídeo** (buffer do
  canal de 8 MB para 256 KB): arquivo continua em segundo plano, sem
  encher a fila do uplink.
- **Minimizar no PC controlado** ao conectar (Permissões, ligado por
  padrão), restaurando ao encerrar a sessão.
