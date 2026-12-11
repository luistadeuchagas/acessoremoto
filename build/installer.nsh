; Acesso Remoto ON — assistente de instalação em tema preto (NSIS/MUI2).
; Fundo preto/cinza escuro com texto claro nas páginas do assistente.
; Limite do NSIS: alguns controles nativos do Windows (botões, campo de
; pasta, barra de progresso) seguem o tema do sistema e não aceitam cor
; personalizada — as imagens laterais/cabeçalho e o fundo das páginas
; são pretos, que é o que o MUI permite controlar sem quebrar o instalador.
!macro customHeader
  !ifdef MUI_BGCOLOR
    !undef MUI_BGCOLOR
  !endif
  !define MUI_BGCOLOR "0B0F17"
  !ifdef MUI_TEXTCOLOR
    !undef MUI_TEXTCOLOR
  !endif
  !define MUI_TEXTCOLOR "E8EDF5"
  !ifdef MUI_HEADERIMAGE_BGCOLOR
    !undef MUI_HEADERIMAGE_BGCOLOR
  !endif
  !define MUI_HEADERIMAGE_BGCOLOR "05080D"
  !ifdef MUI_INSTFILESPAGE_COLORS
    !undef MUI_INSTFILESPAGE_COLORS
  !endif
  !define MUI_INSTFILESPAGE_COLORS "E8EDF5 0B0F17"
  BrandingText "Acesso Remoto ON"
!macroend
