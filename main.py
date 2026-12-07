import os,sqlite3,hashlib,hmac,secrets,json,base64
from pathlib import Path
from datetime import datetime,timedelta
from typing import Optional
from fastapi import FastAPI,HTTPException,Depends,Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field

ROOT=Path(__file__).resolve().parent
DB=Path(os.getenv("DATABASE_PATH",str(ROOT/"menuflow.db"))); DB.parent.mkdir(parents=True,exist_ok=True)
SECRET=os.getenv("SECRET_KEY") or secrets.token_urlsafe(48)
app=FastAPI(title="MenuFlow API",version="2.0.0")
app.add_middleware(CORSMiddleware,allow_origins=["*"],allow_methods=["*"],allow_headers=["*"])
def conn():
 c=sqlite3.connect(DB);c.row_factory=sqlite3.Row;c.execute("PRAGMA foreign_keys=ON");return c
def now():return datetime.utcnow().isoformat(timespec="seconds")
def pw_hash(p):
 s=secrets.token_hex(16);return s+":"+hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),240000).hex()
def pw_ok(p,h):
 try:
  s,d=h.split(":");return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),240000).hex(),d)
 except:return False
def make_token(d):
 b=base64.urlsafe_b64encode(json.dumps({**d,"exp":int((datetime.utcnow()+timedelta(hours=12)).timestamp())}).encode()).decode().rstrip("=")
 return b+"."+hmac.new(SECRET.encode(),b.encode(),hashlib.sha256).hexdigest()
def read_token(t):
 try:
  b,s=t.split(".");assert hmac.compare_digest(s,hmac.new(SECRET.encode(),b.encode(),hashlib.sha256).hexdigest())
  d=json.loads(base64.urlsafe_b64decode(b+"="*((4-len(b)%4)%4)));assert d["exp"]>int(datetime.utcnow().timestamp());return d
 except:raise HTTPException(401,"Sessão inválida ou expirada. Entre novamente.")
def auth(authorization:Optional[str]=Header(None)):
 if not authorization or not authorization.startswith("Bearer "):raise HTTPException(401,"Faça login.")
 u=read_token(authorization[7:])
 if u["role"]=="platform":return u
 with conn() as c:
  r=c.execute("SELECT status FROM restaurants WHERE id=?",(u["rid"],)).fetchone()
  user=c.execute("SELECT active FROM users WHERE id=? AND restaurant_id=?",(u["uid"],u["rid"])).fetchone()
 if not r or r["status"]!="Aprovado":raise HTTPException(403,"Restaurante pendente ou suspenso.")
 if not user or not user["active"]:raise HTTPException(401,"Usuário desativado.")
 return u
def rid(u):
 if u["role"]!="restaurant":raise HTTPException(403,"Acesso não permitido.")
 return u["rid"]
def rows(q,p=()):
 with conn() as c:return [dict(x) for x in c.execute(q,p).fetchall()]
def add(t,fields,vals):
 with conn() as c:
  cur=c.execute(f"INSERT INTO {t}({','.join(fields)}) VALUES({','.join('?' for _ in vals)})",vals);return cur.lastrowid
def init():
 with conn() as c:
  c.executescript("""
  CREATE TABLE IF NOT EXISTS restaurants(id INTEGER PRIMARY KEY,name TEXT NOT NULL,owner TEXT NOT NULL,email TEXT UNIQUE NOT NULL,phone TEXT DEFAULT '',address TEXT DEFAULT '',status TEXT NOT NULL DEFAULT 'Pendente',created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,name TEXT,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,active INTEGER DEFAULT 1,FOREIGN KEY(restaurant_id) REFERENCES restaurants(id));
  CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,name TEXT,category TEXT DEFAULT 'Geral',price REAL DEFAULT 0,description TEXT DEFAULT '',ingredients TEXT DEFAULT '',prep_minutes INTEGER DEFAULT 0,available INTEGER DEFAULT 1);
  CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,name TEXT,category TEXT DEFAULT 'Geral',quantity REAL DEFAULT 0,minimum REAL DEFAULT 0,expiry TEXT DEFAULT '');
  CREATE TABLE IF NOT EXISTS stock_movements(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,stock_id INTEGER,kind TEXT,quantity REAL,note TEXT DEFAULT '',created_at TEXT);
  CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,name TEXT,role TEXT,phone TEXT DEFAULT '',shift TEXT DEFAULT '',hire_date TEXT DEFAULT '',status TEXT DEFAULT 'Ativo');
  CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,customer TEXT,items TEXT,total REAL,status TEXT,prep_minutes INTEGER,created_at TEXT);
  CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,order_id INTEGER,customer TEXT,amount REAL,method TEXT,status TEXT,created_at TEXT);
  CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,description TEXT,amount REAL,created_at TEXT);
  """)
  # Legacy records are retained and assigned to one legacy restaurant, never shared between tenants.
  tables=["products","stock","stock_movements","employees","orders","payments","expenses"]
  for t in tables:
   cols=[x["name"] for x in c.execute(f"PRAGMA table_info({t})")]
   if "restaurant_id" not in cols:c.execute(f"ALTER TABLE {t} ADD COLUMN restaurant_id INTEGER")
  if any(c.execute(f"SELECT COUNT(*) FROM {t} WHERE restaurant_id IS NULL").fetchone()[0] for t in tables):
   r=c.execute("SELECT id FROM restaurants ORDER BY id LIMIT 1").fetchone()
   if not r:
    c.execute("INSERT INTO restaurants(name,owner,email,status,created_at) VALUES('Restaurante legado','Administrador','legado@local.invalid','Aprovado',?)",(now(),));r=c.execute("SELECT id FROM restaurants ORDER BY id LIMIT 1").fetchone()
   for t in tables:c.execute(f"UPDATE {t} SET restaurant_id=? WHERE restaurant_id IS NULL",(r["id"],))
init()

class Signup(BaseModel):
 name:str;owner:str;email:str;password:str=Field(min_length=8);phone:str="";address:str=""
class Login(BaseModel):username:str;password:str
class Product(BaseModel):name:str;category:str="Geral";price:float=0;description:str="";ingredients:str="";prep_minutes:int=0;available:bool=True
class Stock(BaseModel):name:str;category:str="Geral";quantity:float=0;minimum:float=0;expiry:str=""
class Employee(BaseModel):name:str;role:str="Atendente";phone:str="";shift:str="Integral";hire_date:str="";status:str="Ativo"
class Order(BaseModel):customer:str="Cliente balcão";items:str="Pedido";total:float=0;status:str="Aguardando";prep_minutes:int=15
class Payment(BaseModel):order_id:Optional[int]=None;customer:str="Cliente balcão";amount:float=0;method:str="PIX";status:str="Pago"

@app.get("/api/health")
def health():return {"status":"ok","multi_tenant":True}
@app.post("/api/register")
def register(p:Signup):
 email=p.email.strip().lower()
 try:
  with conn() as c:
   c.execute("INSERT INTO restaurants(name,owner,email,phone,address,status,created_at) VALUES(?,?,?,?,?,'Pendente',?)",(p.name,p.owner,email,p.phone,p.address,now()))
   r=c.execute("SELECT last_insert_rowid()").fetchone()[0]
   c.execute("INSERT INTO users(restaurant_id,name,email,password_hash) VALUES(?,?,?,?)",(r,p.owner,email,pw_hash(p.password)))
 except sqlite3.IntegrityError:raise HTTPException(409,"Este e-mail já está cadastrado.")
 return {"ok":True,"message":"Cadastro enviado. Aguarde aprovação do MenuFlow."}
@app.post("/api/login")
def login(p:Login):
 email=p.username.strip().lower();pe=os.getenv("PLATFORM_ADMIN_EMAIL","").lower();pp=os.getenv("PLATFORM_ADMIN_PASSWORD","")
 if pe and pp and hmac.compare_digest(email,pe) and hmac.compare_digest(p.password,pp):
  return {"ok":True,"role":"platform","token":make_token({"role":"platform","user":"Administrador MenuFlow"})}
 with conn() as c:u=c.execute("SELECT u.*,r.name restaurant,r.status FROM users u JOIN restaurants r ON r.id=u.restaurant_id WHERE lower(u.email)=?",(email,)).fetchone()
 if not u or not pw_ok(p.password,u["password_hash"]):raise HTTPException(401,"E-mail ou senha inválidos.")
 if not u["active"]:raise HTTPException(403,"Usuário desativado.")
 if u["status"]!="Aprovado":raise HTTPException(403,"Cadastro aguardando aprovação ou restaurante suspenso.")
 return {"ok":True,"role":"admin","user":u["name"],"restaurant":u["restaurant"],"token":make_token({"role":"restaurant","uid":u["id"],"rid":u["restaurant_id"],"user":u["name"],"restaurant":u["restaurant"]})}
@app.get("/api/platform/restaurants")
def platform_restaurants(u=Depends(auth)):
 if u["role"]!="platform":raise HTTPException(403,"Acesso restrito.")
 return rows("SELECT id,name,owner,email,phone,address,status,created_at FROM restaurants ORDER BY id DESC")
@app.patch("/api/platform/restaurants/{i}")
def platform_status(i:int,p:dict,u=Depends(auth)):
 if u["role"]!="platform":raise HTTPException(403,"Acesso restrito.")
 s=p.get("status")
 if s not in ("Pendente","Aprovado","Suspenso"):raise HTTPException(400,"Status inválido.")
 with conn() as c:cur=c.execute("UPDATE restaurants SET status=? WHERE id=?",(s,i))
 if not cur.rowcount:raise HTTPException(404,"Restaurante não encontrado.")
 return {"ok":True}
@app.get("/api/dashboard")
def dashboard(u=Depends(auth)):
 r=rid(u)
 with conn() as c:
  sales=c.execute("SELECT COALESCE(SUM(amount),0) FROM payments WHERE restaurant_id=? AND status='Pago'",(r,)).fetchone()[0]
  orders=c.execute("SELECT COUNT(*) FROM orders WHERE restaurant_id=? AND status!='Concluído'",(r,)).fetchone()[0]
  low=c.execute("SELECT COUNT(*) FROM stock WHERE restaurant_id=? AND quantity<minimum",(r,)).fetchone()[0]
  team=c.execute("SELECT COUNT(*) FROM employees WHERE restaurant_id=? AND status='Ativo'",(r,)).fetchone()[0]
 return {"sales":sales,"open_orders":orders,"low_stock":low,"active_employees":team}
@app.get("/api/products")
def get_products(u=Depends(auth)):return rows("SELECT * FROM products WHERE restaurant_id=? ORDER BY id DESC",(rid(u),))
@app.post("/api/products")
def post_product(p:Product,u=Depends(auth)):
 r=rid(u);i=add("products",["restaurant_id","name","category","price","description","ingredients","prep_minutes","available"],[r,p.name,p.category,p.price,p.description,p.ingredients,p.prep_minutes,int(p.available)]);return rows("SELECT * FROM products WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.put("/api/products/{i}")
def put_product(i:int,p:Product,u=Depends(auth)):
 r=rid(u)
 with conn() as c:x=c.execute("UPDATE products SET name=?,category=?,price=?,description=?,ingredients=?,prep_minutes=?,available=? WHERE id=? AND restaurant_id=?",(p.name,p.category,p.price,p.description,p.ingredients,p.prep_minutes,int(p.available),i,r))
 if not x.rowcount:raise HTTPException(404,"Produto não encontrado neste restaurante.")
 return rows("SELECT * FROM products WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.delete("/api/products/{i}")
def delete_product(i:int,u=Depends(auth)):
 with conn() as c:x=c.execute("DELETE FROM products WHERE id=? AND restaurant_id=?",(i,rid(u)))
 if not x.rowcount:raise HTTPException(404,"Produto não encontrado neste restaurante.")
 return {"ok":True}
@app.get("/api/stock")
def get_stock(u=Depends(auth)):return rows("SELECT *,CASE WHEN quantity<minimum THEN 'Baixo' ELSE 'Normal' END status FROM stock WHERE restaurant_id=? ORDER BY id DESC",(rid(u),))
@app.post("/api/stock")
def post_stock(p:Stock,u=Depends(auth)):
 r=rid(u);i=add("stock",["restaurant_id","name","category","quantity","minimum","expiry"],[r,p.name,p.category,p.quantity,p.minimum,p.expiry]);return rows("SELECT * FROM stock WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.put("/api/stock/{i}")
def put_stock(i:int,p:Stock,u=Depends(auth)):
 r=rid(u)
 with conn() as c:x=c.execute("UPDATE stock SET name=?,category=?,quantity=?,minimum=?,expiry=? WHERE id=? AND restaurant_id=?",(p.name,p.category,p.quantity,p.minimum,p.expiry,i,r))
 if not x.rowcount:raise HTTPException(404,"Item não encontrado neste restaurante.")
 return rows("SELECT * FROM stock WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.get("/api/stock/movements")
def get_moves(u=Depends(auth)):return rows("SELECT m.*,s.name item_name FROM stock_movements m JOIN stock s ON s.id=m.stock_id AND s.restaurant_id=m.restaurant_id WHERE m.restaurant_id=? ORDER BY m.id DESC",(rid(u),))
@app.post("/api/stock/movements")
def post_move(p:dict,u=Depends(auth)):
 r=rid(u);sid=int(p.get("stock_id",0));q=float(p.get("quantity",0));k=p.get("kind")
 if k not in ("Entrada","Saída") or q<=0:raise HTTPException(400,"Movimento inválido.")
 with conn() as c:
  x=c.execute("SELECT quantity FROM stock WHERE id=? AND restaurant_id=?",(sid,r)).fetchone()
  if not x:raise HTTPException(404,"Item não encontrado neste restaurante.")
  n=x["quantity"]+q if k=="Entrada" else x["quantity"]-q
  if n<0:raise HTTPException(400,"Estoque insuficiente.")
  c.execute("UPDATE stock SET quantity=? WHERE id=? AND restaurant_id=?",(n,sid,r))
  c.execute("INSERT INTO stock_movements(restaurant_id,stock_id,kind,quantity,note,created_at) VALUES(?,?,?,?,?,?)",(r,sid,k,q,str(p.get("note","")),now()))
 return {"ok":True,"quantity":n}
@app.get("/api/employees")
def get_emps(u=Depends(auth)):return rows("SELECT * FROM employees WHERE restaurant_id=? ORDER BY id DESC",(rid(u),))
@app.post("/api/employees")
def post_emp(p:Employee,u=Depends(auth)):
 r=rid(u);i=add("employees",["restaurant_id","name","role","phone","shift","hire_date","status"],[r,p.name,p.role,p.phone,p.shift,p.hire_date,p.status]);return rows("SELECT * FROM employees WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.put("/api/employees/{i}")
def put_emp(i:int,p:Employee,u=Depends(auth)):
 r=rid(u)
 with conn() as c:x=c.execute("UPDATE employees SET name=?,role=?,phone=?,shift=?,hire_date=?,status=? WHERE id=? AND restaurant_id=?",(p.name,p.role,p.phone,p.shift,p.hire_date,p.status,i,r))
 if not x.rowcount:raise HTTPException(404,"Funcionário não encontrado.")
 return rows("SELECT * FROM employees WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.get("/api/orders")
def get_orders(u=Depends(auth)):return rows("SELECT * FROM orders WHERE restaurant_id=? ORDER BY id DESC",(rid(u),))
@app.post("/api/orders")
def post_order(p:Order,u=Depends(auth)):
 r=rid(u);i=add("orders",["restaurant_id","customer","items","total","status","prep_minutes","created_at"],[r,p.customer,p.items,p.total,p.status,p.prep_minutes,now()]);return rows("SELECT * FROM orders WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.patch("/api/orders/{i}/status")
def patch_order(i:int,p:dict,u=Depends(auth)):
 r=rid(u);s=p.get("status")
 if s not in ("Aguardando","Em preparo","Concluído"):raise HTTPException(400,"Status inválido.")
 with conn() as c:x=c.execute("UPDATE orders SET status=? WHERE id=? AND restaurant_id=?",(s,i,r))
 if not x.rowcount:raise HTTPException(404,"Pedido não encontrado neste restaurante.")
 return rows("SELECT * FROM orders WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.get("/api/payments")
def get_payments(u=Depends(auth)):return rows("SELECT * FROM payments WHERE restaurant_id=? ORDER BY id DESC",(rid(u),))
@app.post("/api/payments")
def post_payment(p:Payment,u=Depends(auth)):
 r=rid(u)
 if p.order_id and not rows("SELECT id FROM orders WHERE id=? AND restaurant_id=?",(p.order_id,r)):raise HTTPException(404,"Pedido não encontrado neste restaurante.")
 i=add("payments",["restaurant_id","order_id","customer","amount","method","status","created_at"],[r,p.order_id,p.customer,p.amount,p.method,p.status,now()]);return rows("SELECT * FROM payments WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.post("/api/expenses")
def post_expense(p:dict,u=Depends(auth)):
 r=rid(u);i=add("expenses",["restaurant_id","description","amount","created_at"],[r,str(p.get("description","Despesa")),float(p.get("amount",0)),now()]);return rows("SELECT * FROM expenses WHERE id=? AND restaurant_id=?",(i,r))[0]
@app.get("/api/reports")
def reports(u=Depends(auth)):
 r=rid(u)
 with conn() as c:
  s=c.execute("SELECT COALESCE(SUM(amount),0) FROM payments WHERE restaurant_id=? AND status='Pago'",(r,)).fetchone()[0]
  e=c.execute("SELECT COALESCE(SUM(amount),0) FROM expenses WHERE restaurant_id=?",(r,)).fetchone()[0]
  n=c.execute("SELECT COUNT(*) FROM payments WHERE restaurant_id=? AND status='Pago'",(r,)).fetchone()[0]
  m=[dict(x) for x in c.execute("SELECT method,SUM(amount) total FROM payments WHERE restaurant_id=? AND status='Pago' GROUP BY method",(r,))]
  cats=[dict(x) for x in c.execute("SELECT category,SUM(price) total FROM products WHERE restaurant_id=? GROUP BY category",(r,))]
 return {"sales":s,"expenses":e,"result":s-e,"payments_count":n,"average_ticket":s/n if n else 0,"by_method":m,"by_category":cats}
app.mount("/",StaticFiles(directory=ROOT/"frontend",html=True),name="frontend")
