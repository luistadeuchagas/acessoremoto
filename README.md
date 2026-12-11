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
5. Durante a sessão: faixa vermelha de sessão ativa nos dois lados, botão
   **Desconectar** sempre acessível, chat, transferência de arquivos com
   confirmação, clipboard de texto, captura de tela, tela cheia, qualidade
   adaptativa e seleção de monitor.
6. Favoritos e sessões recentes ficam salvos localmente para reconectar
   com um clique no código.

## Acesso automático (desacompanhado)

- Vem **desligado por padrão** e **não existe senha de fábrica**.
- Para ativar: em "Acesso automático", defina uma senha forte (mínimo de
  8 caracteres), clique em **Salvar senha** e ligue o interruptor. A tela
  inicial mostra claramente se está **LIGADO** ou **DESLIGADO**.
- A senha é guardada somente como **hash scrypt com salt**, no arquivo de
  configuração local do usuário — nunca em texto puro, nunca em log e
  nunca no repositório.
- Senha errada é recusada com limite de tentativas e espera progressiva.
- Mesmo no acesso automático há faixa visível de sessão ativa, notificação
  com o código de quem conectou, botão de desconectar/revogar controle e
  registro local das conexões (data/hora, código remoto, manual/automático).
- Para desativar: desligue o interruptor a qualquer momento. Para trocar a
  senha, digite a nova e clique em **Salvar senha** de novo.

## Permissões e funções da sessão

Nas configurações você controla: permitir controle de mouse/teclado,
transferência de arquivos, sincronização de clipboard e qualidade de
imagem (Automática/Alta/Equilibrada/Rápida). O controle usa coordenadas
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
   `Acesso-Remoto-ON-1.0.0-portable.exe` (portátil, sem instalar).
   Na primeira vez o SmartScreen pode avisar que o app não é assinado:
   **Mais informações → Executar assim mesmo**.

## Rodar localmente (desenvolvimento)

Requer Node.js 20+.

```powershell
npm install
npm test
npm start
npm run dist   # gera dist/Acesso-Remoto-ON-1.0.0-portable.exe
```

## Como funciona por dentro

- App Electron único (host + visualizador), interface em pt-BR.
- Conexão WebRTC com sinalização PeerJS (broker público `0.peerjs.com`,
  ID derivado do código com prefixo próprio) e STUN público.
- Senha de sessão: desafio com nonce e prova em hash SHA-256 — a senha não
  trafega. Senha de acesso automático: trafega somente dentro do canal de
  dados criptografado do WebRTC e é conferida contra o hash scrypt no
  processo principal do PC acessado.
- Tela via captura de desktop do Electron (ideal 1080p/30fps, adaptativo);
  mouse/teclado injetados com `@nut-tree-fork/nut-js`, carregado sob demanda
  (se o binário nativo falhar, o app avisa e o restante continua funcionando).

## Limitações honestas

- **NAT simétrico / redes muito fechadas:** sem um servidor TURN próprio,
  algumas conexões podem não fechar (o STUN público resolve a maioria dos
  casos domésticos). Para uso profissional, configure um TURN.
- **Ctrl+Alt+Del, tela de logon e prompts UAC:** não acessíveis nesta
  versão (exigiriam um serviço do Windows). Por isso essas funções não
  aparecem na interface.
- **Wake-on-LAN:** não incluído nesta versão.
- O executável não é assinado digitalmente (SmartScreen/antivírus podem
  alertar). Distribuir sem alerta exige certificado de assinatura de código.
- Qualidade e latência dependem do upload de quem compartilha a tela.
