# NKS1097 - HomoScan

Motor em português para detecção de ataques homográficos IDN, typosquatting, falsificação de marca e análise de risco visual com **grau de correlação de homografia de 0% a 100%**.

**Autor:** Natanael Krindges ([@nks1097](https://github.com/nks1097))  
**Base técnica:** Aprimorado a partir do motor `dnstwist` (Apache License 2.0), com novos conjuntos de homografias, normalização Unicode/IDNA2008 e pontuação percentual de similaridade visual.

---

## Principais Recursos e Melhorias

- **Conjuntos Dedicados `Tops` e `Tops+` (substituição única, sem cirílicos, acionáveis por flag):**
  - **`--tops` (ou `--fuzzers tops`):** inclui `ċ`, `ẹ`, `ė`, `ġ`, `ı`, `ï`, `í`, `ì`, `į`, `ĵ`, `ņ`, `ơ`, `ọ`, `ţ`, `ư`, `ų`, `ż`, `ȧ` (`ȧ`), `ạ` (`ạ`), `ị` (`ị`), `ȯ` (`ȯ`), `ş`, `ł`, `đ`, `ß`, `ą`, `ę`, `ľ`, `I`, `ỵ`, `y̨`, `y̧`, `e̛`, `t̛`, `i̛`, `f̛`, `g̛`, `y̛`, `s̛`, `ɓ`, `ƙ`, `ʋ`, `Ɩ` (`ɩ`), substituindo **apenas 1 caractere por variação** e **sem misturar caracteres cirílicos**.
  - **`--tops+` / `--tops-plus` (ou `--fuzzers tops+`):** inclui os caracteres de altíssima confusão visual `ı`, `ɗ`, `ƴ`, `ɩ`, `ƒ`, `0`, também substituindo **apenas 1 caractere por variação** e **sem cirílicos**.
  - **Tratamento inteligente de grafemas compostos:** preservação de marcas combinantes (`e̛`, `t̛`, `i̛`, `f̛`, `g̛`, `y̛`, `s̛`, `y̨`, `y̧`) e normalização automática para **NFC** antes da codificação Punycode/IDNA2008.
- **Homografias Adicionais Ampliadas:** inclusão de equivalências cirílicas, gregas e latinas extras (`а`, `с`, `е`, `о`, `р`, `х`, `у`, `і`, `ѕ`, `ј`, `ԁ`, `һ`, `ɡ`, `α`, `ϲ`, `ι`, `κ`, `ν`, `ο`, `ρ`, `τ`, `υ`, `χ`) e dígrafos visuais (`rn`↔`m`, `vv`↔`w`, `uu`↔`w`, `cl`↔`d`, `nn`↔`m`, `ii`↔`u`, `ri`↔`n`, `lo`↔`b`, `ss`↔`ß`).
- **Grau de Correlação de Homografia (0% a 100%):**
  - Todo domínio gerado recebe o campo `CORRELACAO` (ex.: `96.0%`) baseado em alinhamento ponderado de grafemas visuais, dígrafos confusáveis e correspondência de TLD/subdomínio.
  - Exibido na saída **CLI** (`CORRELACAO:95%`), **JSON** (`"homografia_correlacao": 95.0`) e **CSV** (coluna `homografia_correlacao`).
  - Filtro nativo via **`--min-correlacao <0..100>`**.
- **Interface 100% em Português (PT-BR):** ajuda, progresso em tempo real, alertas DNS/WHOIS, formatos de saída e suporte a cores ANSI no Windows 10/11.
- **Dicionário em Português (`dictionaries/portuguese.dict`):** termos frequentes de phishing voltados ao cenário brasileiro (`pix`, `acesso`, `atendimento`, `seguranca`, `autenticacao`, etc.).

---

## Instalação

```bash
# Clonar o repositório
git clone https://github.com/nks1097/nks1097-homoscan.git

# Entrar na pasta do projeto
cd nks1097-homoscan

# Instalar dependências recomendadas
pip install -r requirements.txt
```

> Para uso básico de permutações e resolução DNS simples, apenas `idna` (ou a biblioteca padrão Python) já permite gerar variações e consultar registros. Para recursos completos (DNS avançado, GeoIP, LSH `ssdeep`/`tlsh`), instale as dependências de `requirements.txt`.

---

## Exemplos de Uso

```bash
# Exibir ajuda completa em português
python homoscan.py --help

# Varredura completa (inclui homoglyph, tops, tops+ e demais algoritmos)
python homoscan.py exemplo.com.br

# Gerar apenas permutações Tops Homografias com correlação exibida em Unicode
python homoscan.py exemplo.com.br --tops --unicode -f cli

# Combinar Tops e Tops+ filtrando apenas correlação >= 85%
python homoscan.py exemplo.com.br --tops --tops+ --min-correlacao 85 --format json

# Selecionar fuzzers específicos via --fuzzers
python homoscan.py exemplo.com.br --fuzzers tops,tops+,homoglyph -f csv -o resultado.csv

# Usar dicionário em português e exibir somente domínios registrados
python homoscan.py exemplo.com.br -d dictionaries/portuguese.dict -r
```

---

## Principais Flags Adicionadas

| Flag | Descrição |
| :--- | :--- |
| `--tops` | Ativa o conjunto **Tops Homografias** (pode ser combinada com `--tops+` ou `--fuzzers`). |
| `--tops+`, `--tops-plus` | Ativa o conjunto **Tops+ Homografias** (`ı`, `ɗ`, `ƴ`, `ɩ`, `ƒ`, `0`). |
| `--fuzzers tops,tops+` | Seleciona algoritmos específicos por nome (`tops`, `tops+`, `homoglyph`, `cyrillic`, etc.). |
| `--min-correlacao <0..100>` | Filtra somente variações com grau de correlação visual maior ou igual ao percentual informado. |
| `--unicode` | Exibe domínios homográficos em Unicode legível (já ativo por padrão em todas as saídas). |
| `--punycode` | Exibe os domínios IDN em formato técnico Punycode (`xn--...`) em vez de Unicode. |

---

## Licença

Distribuído sob a **Apache License 2.0** — consulte o arquivo [LICENSE](LICENSE).
