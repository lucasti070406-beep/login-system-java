# Login Java

Projeto de estudo de Java para praticar como funciona um sistema de login por trás de um site. A ideia é ter uma tela de cadastro, uma de login e uma página que só abre depois de entrar na conta.

## O que tem no projeto

- Cadastro com e-mail e senha
- Validação de campos e confirmação de senha
- Login, logout e sessão de 30 minutos
- Senhas armazenadas com hash PBKDF2, sem salvar a senha original
- Proteção dos formulários contra CSRF
- Tela responsiva com tema escuro
- Armazenamento local dos usuários

## Tecnologias

Java 17+, HTML e CSS. Usei o servidor HTTP nativo do Java, sem frameworks ou dependências externas.

## Como rodar

Na pasta do projeto, execute:

```bash
javac -encoding UTF-8 -d out src/App.java
java -cp out App
```

Depois abra http://localhost:8080 no navegador.

Para rodar os testes (Python 3 instalado), depois de compilar:

```bash
python tests/smoke.py
```

## Próximos passos

A ideia é evoluir o projeto usando Spring Boot e um banco de dados como PostgreSQL. Também quero estudar limitação de tentativas de login e HTTPS.

Por enquanto é um projeto para aprendizado e uso local, não para produção.
