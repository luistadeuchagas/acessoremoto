; Acesso Remoto ON - assistente de instalacao em tema preto (NSIS/MUI2).
; O tema preto vem das imagens laterais/cabecalho (installerSidebar.bmp e
; installerHeader.bmp). As cores MUI_BGCOLOR/MUI_TEXTCOLOR nao podem ser
; redefinidas aqui: o customHeader roda depois da interface MUI e
; redefini-las quebra as macros MUI_INTERFACE/MUI_UNPAGE (erro visto no
; GitHub Actions). Manter apenas o texto de marca, que e seguro neste ponto.
!macro customHeader
  BrandingText "Acesso Remoto ON"
!macroend
