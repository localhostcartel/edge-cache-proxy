import http from 'k6/http';
import { check } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const BASE_URL = __ENV.EDGE_URL || 'http://127.0.0.1:8080';

const cacheHitRate = new Rate('edge_cache_hit_ratio');
const coldLatency = new Trend('cold_request_duration_ms', true);
const warmLatency = new Trend('warm_request_duration_ms', true);

export const options = {
  scenarios: {
    cold_cache_miss: {
      executor: 'constant-arrival-rate',
      rate: 40,
      timeUnit: '1s',
      duration: '10s',
      preAllocatedVUs: 20,
      maxVUs: 50,
      exec: 'coldScenario',
    },
    warm_cache_hit: {
      executor: 'constant-arrival-rate',
      rate: 250,
      timeUnit: '1s',
      duration: '15s',
      preAllocatedVUs: 30,
      maxVUs: 80,
      startTime: '12s',
      exec: 'warmScenario',
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    warm_request_duration_ms: ['p(99)<15'],
    edge_cache_hit_ratio: ['rate>0.95'],
  },
};

export function coldScenario() {
  const uniqueKey = `${__VU}-${__ITER}`;
  const res = http.get(`${BASE_URL}/catalog/item?id=${uniqueKey}`);
  check(res, {
    'cold status is 200': (r) => r.status === 200,
    'cold X-Cache is MISS': (r) => r.headers['X-Cache'] === 'MISS',
  });
  coldLatency.add(res.timings.duration);
}

export function warmScenario() {
  const hotId = __ITER % 10;
  const res = http.get(`${BASE_URL}/catalog/hot?id=${hotId}`);
  const hit = res.headers['X-Cache'] === 'HIT' || res.headers['X-Cache'] === 'STALE';
  cacheHitRate.add(hit);
  check(res, {
    'warm status is 200': (r) => r.status === 200,
  });
  warmLatency.add(res.timings.duration);
}
