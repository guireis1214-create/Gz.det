# MenuFlow — gestão multi-restaurantes

## Modelo de acesso
- Não existe marketplace, catálogo público ou cadastro de cliente final.
- Cada restaurante solicita seu cadastro com nome, responsável, e-mail e senha.
- Novos restaurantes ficam **Pendentes** e só entram depois da aprovação do administrador MenuFlow.
- Cada usuário de restaurante está ligado a um único `restaurant_id`.
- Produtos, estoque, movimentos, funcionários, pedidos, pagamentos e despesas são sempre consultados/alterados com filtro pelo `restaurant_id` autenticado.
- A API exige token assinado em todas as rotas privadas. IDs de outros restaurantes não podem ser usados para consultar, editar ou excluir registros.
- O administrador da plataforma pode aprovar ou suspender restaurantes; não usa o painel operacional dos restaurantes.

## Variáveis obrigatórias/recomendadas no Render
Configure em **Environment**:
- `SECRET_KEY`: string aleatória longa e secreta, fixa entre deploys.
- `PLATFORM_ADMIN_EMAIL`: e-mail exclusivo do administrador geral.
- `PLATFORM_ADMIN_PASSWORD`: senha forte do administrador geral.

Sem as duas últimas variáveis, o login de suporte/plataforma fica desativado. Não há senha padrão `admin/123456`.

## Banco e persistência
O projeto usa SQLite em `DATABASE_PATH` (padrão `menuflow.db`). Em Render, o disco do filesystem de um serviço gratuito pode ser efêmero: para manter os dados entre deploys/reinícios, configure um Persistent Disk em plano compatível e defina `DATABASE_PATH=/var/data/menuflow.db`, montando o disco em `/var/data`. Não use este SQLite em múltiplas instâncias simultâneas. Para escalar horizontalmente, migrar para PostgreSQL antes de ativar mais de uma instância.

## Instalação
`pip install -r requirements.txt`
`uvicorn main:app --host 0.0.0.0 --port 8000`

## Observações
- A inicialização faz uma migração simples das tabelas antigas, atribuindo registros legados sem `restaurant_id` a um único restaurante legado. Os registros antigos são preservados, mas não são compartilhados com novas contas.
- Faça backup do banco antes de substituir a versão atualmente publicada.
- Teste com dois restaurantes distintos: aprove ambos, crie produtos diferentes e confirme que cada login só enxerga os próprios dados.
