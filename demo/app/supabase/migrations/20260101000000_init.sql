-- Initial schema.
create table public.profiles (
  id uuid primary key references auth.users (id),
  display_name text
);
alter table public.profiles enable row level security;
create policy "profiles are private" on public.profiles
  for select using (auth.uid() = id);

create table public.invoices (
  id bigint generated always as identity primary key,
  customer_id uuid not null,
  total numeric(12, 2) not null
);

create table public.comments (
  id bigint generated always as identity primary key,
  author_id uuid not null,
  body text not null
);
alter table public.comments enable row level security;
create policy "comments are readable" on public.comments
  for select using (true);
