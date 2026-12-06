create table public.profiles (id uuid primary key, email text, role text default 'user');
create table public.orders (id uuid primary key, user_id uuid not null, total int, status text);
create table public.project_members (project_id uuid, email text, role text);
