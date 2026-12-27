package iam

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

type redisSessions struct{ db *redis.Client }

func (s redisSessions) Create(ctx context.Context, key, value string, until time.Time) error {
	return s.db.Do(ctx, "SET", key, value, "NX", "PXAT", until.UnixMilli()).Err()
}

func (s redisSessions) Load(ctx context.Context, key string) (string, error) {
	value, err := s.db.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", ErrNoSession
	}
	return value, err
}

// GET 不会读到已到期的键；比较版本和写入绝对截止时间在同一个脚本内完成。
var replaceSession = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[1], ARGV[2], 'PXAT', ARGV[3])
return 1`)

func (s redisSessions) Replace(ctx context.Context, key, old, next string, until time.Time) (bool, error) {
	n, err := replaceSession.Run(ctx, s.db, []string{key}, old, next, until.UnixMilli()).Int64()
	return n == 1, err
}

var deleteSessionVersion = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
return redis.call('DEL', KEYS[1])`)

func (s redisSessions) DeleteVersion(ctx context.Context, key, old string) (bool, error) {
	n, err := deleteSessionVersion.Run(ctx, s.db, []string{key}, old).Int64()
	return n == 1, err
}

func (s redisSessions) Delete(ctx context.Context, key string) error {
	return s.db.Del(ctx, key).Err()
}
