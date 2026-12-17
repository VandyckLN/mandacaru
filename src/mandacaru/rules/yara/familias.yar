/*
  Regras de familia: assinaturas de uma familia conhecida, nao de uma tecnica. So elas levam
  `family` + `auto_contain = true`, e o modo misto do Windows contem o arquivo sem perguntar.
  Por isso cada regra exige varios trechos exclusivos da familia juntos, e uma regra nova so ganha
  `auto_contain` depois de passar no validador contra o corpus (tools/treino/validar_regras.py):
  zero acertos nos legitimos.
*/

rule Mirai_Tabela_Credenciais
{
    meta:
        description = "Mirai: tabela de senhas de telnet do codigo original (XOR 0x22)"
        severity = "CRITICAL"
        family = "Mirai"
        auto_contain = true
        mitre = "T1110.001,T1498"
    strings:
        // pares do scanner.c original, ja ofuscados com a chave 0xdeadbeef (byte 0x22), com o \0 do fim
        $xc3511 = { 5A 41 11 17 13 13 00 }     // xc3511
        $vizxv = { 54 4B 58 5A 54 00 }         // vizxv
        $default = { 46 47 44 43 57 4E 56 00 } // default
        $xmhdipc = { 5A 4F 4A 46 4B 52 41 00 } // xmhdipc
        $support = { 51 57 52 52 4D 50 56 00 } // support
        $admin = { 43 46 4F 4B 4C 00 }         // admin
    condition:
        uint32(0) == 0x464c457f and 4 of them
}

rule Gafgyt_Comandos_CnC
{
    meta:
        description = "Gafgyt/Bashlite: comandos do servidor de controle do codigo vazado"
        severity = "CRITICAL"
        family = "Gafgyt"
        auto_contain = true
        mitre = "T1071,T1498"
    strings:
        $lol = "LOLNOGTFO" fullword
        $kill = "KILLATTK" fullword
        $ip = "GETLOCALIP" fullword
    condition:
        uint32(0) == 0x464c457f and 2 of them
}
