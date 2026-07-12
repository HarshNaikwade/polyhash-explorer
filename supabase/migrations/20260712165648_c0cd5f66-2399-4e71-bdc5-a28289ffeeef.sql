insert into public.api_keys (name, key_hash, rate_limit_per_min)
values ('live-test', '1f31164a929fa3e090c88701851a8b595d01a11c7e0f47a2853ab4be80eb53f9', 240)
on conflict (name) do update set key_hash = excluded.key_hash, revoked = false;