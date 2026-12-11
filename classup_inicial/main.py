
from contextlib import asynccontextmanager
from hashlib import pbkdf2_hmac
from secrets import token_hex

from fastapi import FastAPI, Form, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlmodel import Session, select
from sqlalchemy import inspect, text
from starlette.middleware.sessions import SessionMiddleware

from database import engine, criar_banco_tabelas
from models import (
    Usuario,
    Aluno,
    Turma,
    Professor,
    Disciplina,
    Atividade,
    Nota,
    Configuracao
)


SECRET_KEY = "troque-esta-chave-antes-de-publicar"
ADMIN_EMAIL = "admin@classup.local"
ADMIN_SENHA = "ClassUp123!"
ROUNDS = 200000


def hash_senha(senha):
    salt = token_hex(16)

    digest = pbkdf2_hmac(
        "sha256",
        senha.encode(),
        salt.encode(),
        ROUNDS
    ).hex()

    return salt + "$" + digest


def verificar_senha(senha, armazenada):
    try:
        salt, digest = armazenada.split("$", 1)

        tentativa = pbkdf2_hmac(
            "sha256",
            senha.encode(),
            salt.encode(),
            ROUNDS
        ).hex()

        return tentativa == digest

    except ValueError:
        return False


def migrar_banco():
    criar_banco_tabelas()

    inspector = inspect(engine)

    if inspector.has_table("atividade"):
        colunas = [
            coluna["name"]
            for coluna in inspector.get_columns("atividade")
        ]

        if "semestre" not in colunas:
            with engine.begin() as conexao:
                conexao.execute(
                    text(
                        "ALTER TABLE atividade "
                        "ADD COLUMN semestre INTEGER NOT NULL DEFAULT 1"
                    )
                )


def obter_configuracao(s):
    configuracao = s.exec(
        select(Configuracao)
    ).first()

    if not configuracao:
        configuracao = Configuracao(
            quantidade_semestres=2
        )

        s.add(configuracao)
        s.commit()
        s.refresh(configuracao)

    return configuracao


@asynccontextmanager
async def lifespan(app: FastAPI):
    migrar_banco()

    with Session(engine) as s:
        administrador = s.exec(
            select(Usuario).where(
                Usuario.email == ADMIN_EMAIL
            )
        ).first()

        if not administrador:
            administrador = Usuario(
                nome="Administrador",
                email=ADMIN_EMAIL,
                senha_hash=hash_senha(ADMIN_SENHA),
                papel="admin"
            )

            s.add(administrador)
            s.commit()

        obter_configuracao(s)

    yield


app = FastAPI(
    title="ClassUp",
    lifespan=lifespan
)


app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=False
)


app.mount(
    "/static",
    StaticFiles(directory="static"),
    name="static"
)


templates = Jinja2Templates(
    directory="templates"
)


def sessao():
    with Session(engine) as s:
        yield s


def usuario_atual(request: Request, s: Session):
    usuario_id = request.session.get("usuario_id")

    if usuario_id:
        return s.get(Usuario, usuario_id)

    return None


def exigir(request: Request, s: Session, papeis):
    usuario = usuario_atual(request, s)

    if not usuario:
        raise HTTPException(
            status_code=303,
            detail="Faça login",
            headers={
                "Location": "/login"
            }
        )

    if usuario.papel not in papeis:
        raise HTTPException(
            status_code=403,
            detail="Acesso não permitido"
        )

    return usuario


def render(request: Request, nome: str, **contexto):
    return templates.TemplateResponse(
        request=request,
        name=nome,
        context=contexto
    )


def obter_professor(s, usuario):
    return s.exec(
        select(Professor).where(
            Professor.usuario_id == usuario.id
        )
    ).first()


def obter_aluno(s, usuario):
    return s.exec(
        select(Aluno).where(
            Aluno.usuario_id == usuario.id
        )
    ).first()


def obter_disciplinas_professor(s, professor):
    if not professor:
        return []

    return s.exec(
        select(Disciplina).where(
            Disciplina.professor_id == professor.id
        )
    ).all()


def validar_semestre(s, semestre):
    configuracao = obter_configuracao(s)

    if semestre < 1 or semestre > configuracao.quantidade_semestres:
        raise HTTPException(
            status_code=400,
            detail="Semestre inválido."
        )


@app.get("/", response_class=HTMLResponse)
def inicio(
    request: Request,
    s: Session = Depends(sessao)
):
    usuario = usuario_atual(request, s)

    return render(
        request,
        "index.html",
        usuario=usuario
    )


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render(
        request,
        "login.html",
        erro=""
    )


@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    senha: str = Form(...),
    s: Session = Depends(sessao)
):
    email = email.strip().lower()

    usuario = s.exec(
        select(Usuario).where(
            Usuario.email == email
        )
    ).first()

    if not usuario or not verificar_senha(
        senha,
        usuario.senha_hash
    ):
        return render(
            request,
            "login.html",
            erro="E-mail ou senha inválidos."
        )

    request.session.clear()
    request.session["usuario_id"] = usuario.id

    return RedirectResponse(
        "/painel",
        status_code=303
    )


@app.post("/logout")
def logout(request: Request):
    request.session.clear()

    return RedirectResponse(
        "/",
        status_code=303
    )


@app.get("/painel", response_class=HTMLResponse)
def painel(
    request: Request,
    s: Session = Depends(sessao)
):
    usuario = exigir(
        request,
        s,
        ["admin", "aluno", "professor"]
    )

    configuracao = obter_configuracao(s)
    quantidade_semestres = configuracao.quantidade_semestres

    if usuario.papel == "admin":
        return render(
            request,
            "admin.html",
            usuario=usuario,
            turmas=s.exec(select(Turma)).all(),
            alunos=s.exec(select(Aluno)).all(),
            professores=s.exec(select(Professor)).all(),
            disciplinas=s.exec(select(Disciplina)).all(),
            configuracao=configuracao,
            quantidade_semestres=quantidade_semestres,
            configuracao_salva=request.query_params.get(
                "configuracao_salva"
            ) == "1"
        )

    if usuario.papel == "aluno":
        aluno = obter_aluno(s, usuario)

        disciplinas_aluno = []
        atividades_por_disciplina = {}
        notas_tabela = []
        medias_por_disciplina = {}
        medias_semestres = {}

        if aluno:
            disciplinas_aluno = s.exec(
                select(Disciplina).where(
                    Disciplina.turma_id == aluno.turma_id
                )
            ).all()

            for disciplina in disciplinas_aluno:
                atividades_disciplina = s.exec(
                    select(Atividade).where(
                        Atividade.disciplina_id == disciplina.id
                    )
                ).all()

                atividades_info = []
                valores_notas = []
                notas_por_semestre = {}

                for atividade in atividades_disciplina:
                    semestre_atividade = atividade.semestre or 1

                    if semestre_atividade > quantidade_semestres:
                        continue

                    nota = s.exec(
                        select(Nota).where(
                            Nota.aluno_id == aluno.id,
                            Nota.atividade_id == atividade.id
                        )
                    ).first()

                    atividades_info.append({
                        "atividade": atividade,
                        "nota": nota
                    })

                    if nota:
                        valores_notas.append(nota.valor)

                        if semestre_atividade not in notas_por_semestre:
                            notas_por_semestre[semestre_atividade] = []

                        notas_por_semestre[semestre_atividade].append(
                            nota.valor
                        )

                atividades_por_disciplina[disciplina.id] = atividades_info

                if valores_notas:
                    media = sum(valores_notas) / len(valores_notas)
                else:
                    media = None

                medias_por_disciplina[disciplina.id] = media

                medias_semestres[disciplina.id] = {}

                for numero_semestre in range(
                    1,
                    quantidade_semestres + 1
                ):
                    notas_semestre = notas_por_semestre.get(
                        numero_semestre,
                        []
                    )

                    if notas_semestre:
                        media_semestre = (
                            sum(notas_semestre) / len(notas_semestre)
                        )
                    else:
                        media_semestre = None

                    medias_semestres[disciplina.id][
                        numero_semestre
                    ] = media_semestre

                notas_tabela.append({
                    "disciplina": disciplina,
                    "notas": valores_notas,
                    "media": media
                })

        return render(
            request,
            "aluno.html",
            usuario=usuario,
            aluno=aluno,
            disciplinas=disciplinas_aluno,
            atividades_por_disciplina=atividades_por_disciplina,
            medias_por_disciplina=medias_por_disciplina,
            medias_semestres=medias_semestres,
            notas_tabela=notas_tabela,
            quantidade_semestres=quantidade_semestres
        )

    professor = obter_professor(s, usuario)

    disciplinas = obter_disciplinas_professor(
        s,
        professor
    )

    atividades = []
    alunos_professor = []
    turmas_professor = []

    if disciplinas:
        disciplina_ids = [
            disciplina.id
            for disciplina in disciplinas
        ]

        atividades = s.exec(
            select(Atividade).where(
                Atividade.disciplina_id.in_(disciplina_ids)
            )
        ).all()

        turma_ids = list(set(
            disciplina.turma_id
            for disciplina in disciplinas
        ))

        alunos_professor = s.exec(
            select(Aluno).where(
                Aluno.turma_id.in_(turma_ids)
            )
        ).all()

        turmas_professor = s.exec(
            select(Turma).where(
                Turma.id.in_(turma_ids)
            )
        ).all()

    return render(
        request,
        "professor.html",
        usuario=usuario,
        professor=professor,
        disciplinas=disciplinas,
        atividades=atividades,
        alunos=alunos_professor,
        turmas=turmas_professor,
        quantidade_semestres=quantidade_semestres
    )


@app.post("/admin/configuracao")
def configurar_semestres(
    request: Request,
    quantidade_semestres: int = Form(...),
    s: Session = Depends(sessao)
):
    exigir(request, s, ["admin"])

    if quantidade_semestres < 1 or quantidade_semestres > 12:
        raise HTTPException(
            status_code=400,
            detail="A quantidade deve estar entre 1 e 12."
        )

    configuracao = obter_configuracao(s)
    configuracao.quantidade_semestres = quantidade_semestres

    s.add(configuracao)
    s.commit()
    s.refresh(configuracao)

    return RedirectResponse(
        "/painel?configuracao_salva=1",
        status_code=303
    )


@app.post("/admin/turma")
def criar_turma(
    request: Request,
    nome: str = Form(...),
    ano: int = Form(...),
    s: Session = Depends(sessao)
):
    exigir(request, s, ["admin"])

    nome = nome.strip()

    existente = s.exec(
        select(Turma).where(
            Turma.nome == nome
        )
    ).first()

    if existente:
        raise HTTPException(
            status_code=400,
            detail="Esta turma já existe."
        )

    turma = Turma(
        nome=nome,
        ano=ano
    )

    s.add(turma)
    s.commit()

    return RedirectResponse(
        "/painel",
        status_code=303
    )


@app.post("/admin/aluno")
def criar_aluno(
    request: Request,
    nome: str = Form(...),
    email: str = Form(...),
    senha: str = Form(...),
    matricula: str = Form(...),
    turma_id: int = Form(...),
    s: Session = Depends(sessao)
):
    exigir(request, s, ["admin"])

    nome = nome.strip()
    email = email.strip().lower()
    matricula = matricula.strip()

    usuario_existente = s.exec(
        select(Usuario).where(
            Usuario.email == email
        )
    ).first()

    if usuario_existente:
        raise HTTPException(
            status_code=400,
            detail="Este e-mail já está cadastrado."
        )

    aluno_existente = s.exec(
        select(Aluno).where(
            Aluno.matricula == matricula
        )
    ).first()

    if aluno_existente:
        raise HTTPException(
            status_code=400,
            detail="Esta matrícula já está cadastrada."
        )

    turma = s.get(Turma, turma_id)

    if not turma:
        raise HTTPException(
            status_code=400,
            detail="Selecione uma turma válida."
        )

    try:
        usuario = Usuario(
            nome=nome,
            email=email,
            senha_hash=hash_senha(senha),
            papel="aluno"
        )

        s.add(usuario)
        s.flush()

        aluno = Aluno(
            nome=nome,
            matricula=matricula,
            email=email,
            turma_id=turma.id,
            usuario_id=usuario.id
        )

        s.add(aluno)
        s.commit()

    except Exception:
        s.rollback()
        raise

    return RedirectResponse(
        "/painel",
        status_code=303
    )


@app.post("/admin/professor")
def criar_professor(
    request: Request,
    nome: str = Form(...),
    email: str = Form(...),
    senha: str = Form(...),
    telefone: str = Form(""),
    especialidade: str = Form(""),
    s: Session = Depends(sessao)
):
    exigir(request, s, ["admin"])

    nome = nome.strip()
    email = email.strip().lower()
    telefone = telefone.strip()
    especialidade = especialidade.strip()

    usuario_existente = s.exec(
        select(Usuario).where(
            Usuario.email == email
        )
    ).first()

    if usuario_existente:
        raise HTTPException(
            status_code=400,
            detail="Este e-mail já está cadastrado."
        )

    try:
        usuario = Usuario(
            nome=nome,
            email=email,
            senha_hash=hash_senha(senha),
            papel="professor"
        )

        s.add(usuario)
        s.flush()

        professor = Professor(
            nome=nome,
            email=email,
            telefone=telefone,
            especialidade=especialidade,
            usuario_id=usuario.id
        )

        s.add(professor)
        s.commit()

    except Exception:
        s.rollback()
        raise

    return RedirectResponse(
        "/painel",
        status_code=303
    )


@app.post("/admin/disciplina")
def criar_disciplina(
    request: Request,
    nome: str = Form(...),
    carga_horaria: int = Form(0),
    turma_id: int = Form(...),
    professor_id: int = Form(...),
    s: Session = Depends(sessao)
):
    exigir(request, s, ["admin"])

    turma = s.get(Turma, turma_id)
    professor = s.get(Professor, professor_id)

    if not turma:
        raise HTTPException(
            status_code=400,
            detail="Turma inválida."
        )

    if not professor:
        raise HTTPException(
            status_code=400,
            detail="Professor inválido."
        )

    disciplina = Disciplina(
        nome=nome.strip(),
        carga_horaria=carga_horaria,
        turma_id=turma_id,
        professor_id=professor_id
    )

    s.add(disciplina)
    s.commit()

    return RedirectResponse(
        "/painel",
        status_code=303
    )


@app.post("/professor/atividade")
def criar_atividade(
    request: Request,
    titulo: str = Form(...),
    descricao: str = Form(""),
    prazo: str = Form(""),
    disciplina_id: int = Form(...),
    semestre: int = Form(1),
    s: Session = Depends(sessao)
):
    usuario = exigir(
        request,
        s,
        ["professor"]
    )

    professor = obter_professor(
        s,
        usuario
    )

    disciplina = s.get(
        Disciplina,
        disciplina_id
    )

    if (
        not professor
        or not disciplina
        or disciplina.professor_id != professor.id
    ):
        raise HTTPException(
            status_code=403,
            detail="Esta disciplina não pertence ao professor."
        )

    validar_semestre(
        s,
        semestre
    )

    atividade = Atividade(
        titulo=titulo.strip(),
        descricao=descricao.strip(),
        prazo=prazo,
        semestre=semestre,
        disciplina_id=disciplina.id
    )

    s.add(atividade)
    s.commit()

    return RedirectResponse(
        "/painel",
        status_code=303
    )


@app.post("/professor/nota")
def lancar_nota(
    request: Request,
    aluno_id: int = Form(...),
    atividade_id: int = Form(...),
    valor: float = Form(...),
    observacao: str = Form(""),
    s: Session = Depends(sessao)
):
    usuario = exigir(
        request,
        s,
        ["professor"]
    )

    professor = obter_professor(
        s,
        usuario
    )

    aluno = s.get(
        Aluno,
        aluno_id
    )

    atividade = s.get(
        Atividade,
        atividade_id
    )

    if (
        not professor
        or not aluno
        or not atividade
        or not atividade.disciplina
        or atividade.disciplina.professor_id != professor.id
        or atividade.disciplina.turma_id != aluno.turma_id
    ):
        raise HTTPException(
            status_code=403,
            detail="Aluno ou atividade não correspondem às suas disciplinas."
        )

    if valor < 0 or valor > 10:
        raise HTTPException(
            status_code=422,
            detail="A nota deve estar entre 0 e 10."
        )

    nota_existente = s.exec(
        select(Nota).where(
            Nota.aluno_id == aluno_id,
            Nota.atividade_id == atividade_id
        )
    ).first()

    if nota_existente:
        nota_existente.valor = valor
        nota_existente.observacao = observacao.strip()
        s.add(nota_existente)

    else:
        nota = Nota(
            aluno_id=aluno_id,
            atividade_id=atividade_id,
            valor=valor,
            observacao=observacao.strip()
        )

        s.add(nota)

    s.commit()

    return RedirectResponse(
        "/painel",
        status_code=303
    )


@app.get("/contatos", response_class=HTMLResponse)
def contatos(
    request: Request,
    s: Session = Depends(sessao)
):
    usuario = exigir(
        request,
        s,
        ["aluno", "professor", "admin"]
    )

    return render(
        request,
        "contatos.html",
        usuario=usuario,
        professores=s.exec(select(Professor)).all(),
        disciplinas=s.exec(select(Disciplina)).all()
    )
