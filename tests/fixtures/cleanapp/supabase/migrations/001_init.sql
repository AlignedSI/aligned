create table public.profiles (id uuid primary key references auth.users, email text, display_name text, role text default 'user');
alter table public.profiles enable row level security;
create policy "read own profile" on public.profiles for select to authenticated using (auth.uid() = id);
create policy "update own name" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
create table public.orders (id uuid primary key, user_id uuid not null, total int, status text);
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select to authenticated using (auth.uid() = user_id);
