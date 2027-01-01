//
// ntid_elan70_matcher.cpp
// NativeTouchID
//
// Ported from hack-fpc fpcimg.c + elan70.c (ELAN 04f3:0C70, 80x80 raw16).
//

#include "ntid_elan70_matcher.hpp"

#include <math.h>
#include <string.h>

#include <algorithm>
#include <vector>

namespace ntid_elan70 {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kNormPeriod = 10.0;

void boxBlurF(const float *src, float *dst, int w, int h, int r) {
    std::vector<float> tmp(static_cast<size_t>(w) * static_cast<size_t>(h), 0.0f);

    for (int y = 0; y < h; y++) {
        double acc = 0;
        int cnt = 0;
        for (int x = -r; x <= r; x++) {
            int xx = x < 0 ? 0 : (x >= w ? w - 1 : x);
            acc += src[y * w + xx];
            cnt++;
        }
        for (int x = 0; x < w; x++) {
            tmp[static_cast<size_t>(y) * w + x] = static_cast<float>(acc / cnt);
            int out = x - r, in = x + r + 1;
            int xo = out < 0 ? 0 : (out >= w ? w - 1 : out);
            int xi = in < 0 ? 0 : (in >= w ? w - 1 : in);
            acc += src[y * w + xi] - src[y * w + xo];
        }
    }
    for (int x = 0; x < w; x++) {
        double acc = 0;
        int cnt = 0;
        for (int y = -r; y <= r; y++) {
            int yy = y < 0 ? 0 : (y >= h ? h - 1 : y);
            acc += tmp[static_cast<size_t>(yy) * w + x];
            cnt++;
        }
        for (int y = 0; y < h; y++) {
            dst[static_cast<size_t>(y) * w + x] = static_cast<float>(acc / cnt);
            int out = y - r, in = y + r + 1;
            int yo = out < 0 ? 0 : (out >= h ? h - 1 : out);
            int yi = in < 0 ? 0 : (in >= h ? h - 1 : in);
            acc += tmp[static_cast<size_t>(yi) * w + x] - tmp[static_cast<size_t>(yo) * w + x];
        }
    }
}

void bandpass(const uint8_t *src, float *dst, int w, int h) {
    const int n = w * h;
    std::vector<float> f(static_cast<size_t>(n));
    std::vector<float> bg(static_cast<size_t>(n));
    std::vector<float> bg2(static_cast<size_t>(n));

    for (int i = 0; i < n; i++)
        f[static_cast<size_t>(i)] = static_cast<float>(src[i]);
    boxBlurF(f.data(), bg.data(), w, h, 4);
    for (int i = 0; i < n; i++)
        bg[static_cast<size_t>(i)] = f[static_cast<size_t>(i)] - bg[static_cast<size_t>(i)];
    boxBlurF(bg.data(), bg2.data(), w, h, 2);
    for (int i = 0; i < n; i++)
        dst[i] = bg[static_cast<size_t>(i)] - bg2[static_cast<size_t>(i)];
}

inline bool sampleBilinear(const float *img, int w, int h, double x, double y, float *out) {
    if (x < 0 || y < 0 || x > w - 1.001 || y > h - 1.001)
        return false;
    int x0 = static_cast<int>(x), y0 = static_cast<int>(y);
    int x1 = x0 + 1, y1 = y0 + 1;
    if (x1 >= w) x1 = w - 1;
    if (y1 >= h) y1 = h - 1;
    double fx = x - x0, fy = y - y0;
    double v = img[y0 * w + x0] * (1 - fx) * (1 - fy)
             + img[y0 * w + x1] * fx * (1 - fy)
             + img[y1 * w + x0] * (1 - fx) * fy
             + img[y1 * w + x1] * fx * fy;
    *out = static_cast<float>(v);
    return true;
}

void rotateImage(const float *src, float *dst, uint8_t *mask, int w, int h, double rotDeg) {
    double rad = rotDeg * kPi / 180.0;
    double cs = cos(rad), sn = sin(rad);
    double cx = (w - 1) / 2.0, cy = (h - 1) / 2.0;
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            double dx = x - cx, dy = y - cy;
            double sx = cx + dx * cs + dy * sn;
            double sy = cy - dx * sn + dy * cs;
            float v;
            if (sampleBilinear(src, w, h, sx, sy, &v)) {
                dst[y * w + x] = v;
                if (mask) mask[y * w + x] = 1;
            } else {
                dst[y * w + x] = 0;
                if (mask) mask[y * w + x] = 0;
            }
        }
    }
}

struct RidgeEst {
    double period {kNormPeriod};
    double theta {0.0};
    double coh {0.0};
    bool valid {false};
};

RidgeEst ridgeEstimate(const float *img, int w, int h) {
    RidgeEst e;
    double Jxx = 0, Jyy = 0, Jxy = 0;
    for (int y = 1; y < h - 1; y++) {
        for (int x = 1; x < w - 1; x++) {
            double gx = (img[y * w + x + 1] - img[y * w + x - 1]) * 0.5;
            double gy = (img[(y + 1) * w + x] - img[(y - 1) * w + x]) * 0.5;
            Jxx += gx * gx;
            Jyy += gy * gy;
            Jxy += gx * gy;
        }
    }
    double tr = Jxx + Jyy;
    if (tr < 1e-9)
        return e;
    double det = Jxx * Jyy - Jxy * Jxy;
    double disc = sqrt(fmax(0.0, tr * tr / 4 - det));
    e.theta = 0.5 * atan2(2 * Jxy, Jxx - Jyy);
    e.coh = 2 * disc / tr;

    const size_t n = static_cast<size_t>(w) * static_cast<size_t>(h);
    std::vector<float> rot(n, 0.0f);
    std::vector<uint8_t> mask(n, 0);
    std::vector<double> prof(static_cast<size_t>(w), 0.0);
    std::vector<int> cnt(static_cast<size_t>(w), 0);

    rotateImage(img, rot.data(), mask.data(), w, h, -e.theta * 180.0 / kPi);
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            if (!mask[static_cast<size_t>(y) * w + x])
                continue;
            prof[static_cast<size_t>(x)] += rot[static_cast<size_t>(y) * w + x];
            cnt[static_cast<size_t>(x)]++;
        }
    }
    int x0 = w, x1 = -1;
    for (int x = 0; x < w; x++) {
        if (cnt[static_cast<size_t>(x)] > h / 4) {
            if (x < x0) x0 = x;
            if (x > x1) x1 = x;
        }
        if (cnt[static_cast<size_t>(x)] > 0)
            prof[static_cast<size_t>(x)] /= cnt[static_cast<size_t>(x)];
    }

    int L = x1 - x0 + 1;
    if (L >= 24) {
        double mean = 0;
        int m = 0;
        for (int x = x0; x <= x1; x++) {
            mean += prof[static_cast<size_t>(x)];
            m++;
        }
        mean /= m;

        int maxLag = L / 2;
        if (maxLag > 24) maxLag = 24;
        double ac[32] = {0};
        for (int lag = 5; lag <= maxLag; lag++) {
            double num = 0, d1 = 0, d2 = 0;
            for (int x = x0; x + lag <= x1; x++) {
                double a = prof[static_cast<size_t>(x)] - mean;
                double b = prof[static_cast<size_t>(x + lag)] - mean;
                num += a * b;
                d1 += a * a;
                d2 += b * b;
            }
            ac[lag] = (d1 > 1e-12 && d2 > 1e-12) ? num / sqrt(d1 * d2) : 0;
        }
        double gmax = 0;
        for (int lag = 5; lag <= maxLag; lag++)
            if (ac[lag] > gmax) gmax = ac[lag];
        if (gmax > 0.30) {
            for (int lag = 6; lag < maxLag; lag++) {
                if (ac[lag] >= 0.7 * gmax && ac[lag] >= ac[lag - 1] && ac[lag] >= ac[lag + 1]) {
                    double den = ac[lag - 1] - 2 * ac[lag] + ac[lag + 1];
                    double off = fabs(den) > 1e-9 ? 0.5 * (ac[lag - 1] - ac[lag + 1]) / den : 0;
                    if (off > 0.5) off = 0.5;
                    if (off < -0.5) off = -0.5;
                    e.period = lag + off;
                    e.valid = true;
                    break;
                }
            }
        }
    }
    return e;
}

void normalizeToCommon(const float *src, float *dst, int w, int h, const RidgeEst &e) {
    double cx = (w - 1) / 2.0, cy = (h - 1) / 2.0;
    double th = e.valid ? e.theta : 0.0;
    double k = e.valid ? e.period / kNormPeriod : 1.0;
    if (!(k > 0.72 && k < 1.40))
        k = 1.0;
    double cs = cos(th), sn = sin(th);
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            double X = x - cx, Y = y - cy;
            double a = X * k, b = Y;
            double sx = cx + a * cs - b * sn;
            double sy = cy + a * sn + b * cs;
            float v = 0;
            dst[y * w + x] = sampleBilinear(src, w, h, sx, sy, &v) ? v : 0.0f;
        }
    }
}

void normalizePair(const float *tpl, const float *prb, int w, int h, float *nt, float *np) {
    RidgeEst et = ridgeEstimate(tpl, w, h);
    RidgeEst ep = ridgeEstimate(prb, w, h);
    if (et.valid)
        normalizeToCommon(tpl, nt, w, h, et);
    else
        memcpy(nt, tpl, sizeof(float) * static_cast<size_t>(w) * static_cast<size_t>(h));
    if (ep.valid)
        normalizeToCommon(prb, np, w, h, ep);
    else
        memcpy(np, prb, sizeof(float) * static_cast<size_t>(w) * static_cast<size_t>(h));
}

double corrShift(const float *T, const float *P, const uint8_t *mask, int w, int h, int dx, int dy, int *outN) {
    int x0 = dx > 0 ? dx : 0;
    int y0 = dy > 0 ? dy : 0;
    int x1 = (w + dx) < w ? (w + dx) : w;
    int y1 = (h + dy) < h ? (h + dy) : h;
    if (x1 <= x0 || y1 <= y0) {
        if (outN) *outN = 0;
        return 0;
    }

    double st = 0, sp = 0, stt = 0, spp = 0, stp = 0;
    int n = 0;
    for (int y = y0; y < y1; y++) {
        const float *Trow = T + static_cast<size_t>(y) * w;
        const float *Prow = P + static_cast<size_t>(y - dy) * w - dx;
        const uint8_t *Mrow = mask ? mask + static_cast<size_t>(y - dy) * w - dx : nullptr;
        for (int x = x0; x < x1; x++) {
            if (Mrow && !Mrow[x])
                continue;
            double t = Trow[x], p = Prow[x];
            st += t;
            sp += p;
            stt += t * t;
            spp += p * p;
            stp += t * p;
            n++;
        }
    }
    if (outN) *outN = n;
    if (n < 200)
        return 0;
    double cov = stp - st * sp / n;
    double vt = stt - st * st / n;
    double vp = spp - sp * sp / n;
    if (vt <= 1e-9 || vp <= 1e-9)
        return 0;
    return cov / sqrt(vt * vp);
}

void downsample2(const float *src, float *dst, int w, int h) {
    int hw = w / 2, hh = h / 2;
    for (int y = 0; y < hh; y++) {
        for (int x = 0; x < hw; x++) {
            int sx = x * 2, sy = y * 2;
            dst[y * hw + x] = 0.25f * (src[sy * w + sx] + src[sy * w + sx + 1]
                                     + src[(sy + 1) * w + sx] + src[(sy + 1) * w + sx + 1]);
        }
    }
}

// Double-precision separable box blur used by ridgeScore().
void boxBlurD(const double *src, double *dst, double *tmp, int w, int h, int r) {
    const double inv = 1.0 / (2 * r + 1);
    for (int y = 0; y < h; y++) {
        const double *row = src + static_cast<size_t>(y) * w;
        double *out = tmp + static_cast<size_t>(y) * w;
        double acc = 0;
        for (int k = -r; k <= r; k++) {
            int x = k < 0 ? 0 : (k >= w ? w - 1 : k);
            acc += row[x];
        }
        for (int x = 0; x < w; x++) {
            out[x] = acc * inv;
            int xo = x - r < 0 ? 0 : x - r;
            int xn = x + r + 1 >= w ? w - 1 : x + r + 1;
            acc += row[xn] - row[xo];
        }
    }
    for (int x = 0; x < w; x++) {
        double acc = 0;
        for (int k = -r; k <= r; k++) {
            int y = k < 0 ? 0 : (k >= h ? h - 1 : k);
            acc += tmp[static_cast<size_t>(y) * w + x];
        }
        for (int y = 0; y < h; y++) {
            dst[static_cast<size_t>(y) * w + x] = acc * inv;
            int yo = y - r < 0 ? 0 : y - r;
            int yn = y + r + 1 >= h ? h - 1 : y + r + 1;
            acc += tmp[static_cast<size_t>(yn) * w + x] - tmp[static_cast<size_t>(yo) * w + x];
        }
    }
}

} // namespace

void normalizeRawFrame(const uint8_t *raw16, uint8_t *grayOut) {
    const int n = static_cast<int>(kPixelCount);
    static constexpr int kHistSize = 1 << 14;
    std::vector<int> hist(kHistSize, 0);

    int vmin = 1 << 16, vmax = 0;
    for (int i = 0; i < n; i++) {
        unsigned v = static_cast<unsigned>(raw16[2 * i]) | (static_cast<unsigned>(raw16[2 * i + 1]) << 8);
        if (v >= (1U << 14))
            v = (1U << 14) - 1;
        hist[v]++;
        if (static_cast<int>(v) < vmin) vmin = static_cast<int>(v);
        if (static_cast<int>(v) > vmax) vmax = static_cast<int>(v);
    }

    int cLo = (n * 2) / 100, cHi = n - cLo;
    int lo = vmin, hi = vmax, acc = 0;
    bool gotLo = false;
    for (int v = 0; v < kHistSize; v++) {
        acc += hist[static_cast<size_t>(v)];
        if (!gotLo && acc >= cLo) {
            lo = v;
            gotLo = true;
        }
        if (acc >= cHi) {
            hi = v;
            break;
        }
    }
    int span = hi - lo;
    if (span < 200)
        span = 200;
    for (int i = 0; i < n; i++) {
        unsigned v = static_cast<unsigned>(raw16[2 * i]) | (static_cast<unsigned>(raw16[2 * i + 1]) << 8);
        int s = (static_cast<int>(v) - lo) * 255 / span;
        if (s < 0) s = 0;
        if (s > 255) s = 255;
        grayOut[i] = static_cast<uint8_t>(s);
    }
}

double ridgeScore(const uint8_t *raw16) {
    const int n = static_cast<int>(kPixelCount);
    std::vector<double> g(static_cast<size_t>(n), 0.0);
    std::vector<double> lo(static_cast<size_t>(n), 0.0);
    std::vector<double> hi(static_cast<size_t>(n), 0.0);
    std::vector<double> tmp(static_cast<size_t>(n), 0.0);

    double mean = 0;
    for (int i = 0; i < n; i++) {
        unsigned v = static_cast<unsigned>(raw16[2 * i]) | (static_cast<unsigned>(raw16[2 * i + 1]) << 8);
        g[static_cast<size_t>(i)] = static_cast<double>(v);
        mean += static_cast<double>(v);
    }
    mean /= n;

    double var = 0;
    for (int i = 0; i < n; i++) {
        double d = g[static_cast<size_t>(i)] - mean;
        var += d * d;
    }
    if (var <= 0)
        return 0;

    boxBlurD(g.data(), lo.data(), tmp.data(), static_cast<int>(kImageWidth), static_cast<int>(kImageHeight), 1);
    boxBlurD(g.data(), hi.data(), tmp.data(), static_cast<int>(kImageWidth), static_cast<int>(kImageHeight), 6);

    double sd = 0, sd2 = 0;
    for (int i = 0; i < n; i++) {
        double d = lo[static_cast<size_t>(i)] - hi[static_cast<size_t>(i)];
        sd += d;
        sd2 += d * d;
    }
    double m = sd / n;
    double dv = sd2 / n - m * m;
    return dv > 0 ? dv / (var / n) : 0;
}

void preprocess(const uint8_t *gray, float *dst) {
    const int n = static_cast<int>(kPixelCount);
    bandpass(gray, dst, static_cast<int>(kImageWidth), static_cast<int>(kImageHeight));
    double mean = 0;
    for (int i = 0; i < n; i++)
        mean += dst[i];
    mean /= n;
    double var = 0;
    for (int i = 0; i < n; i++) {
        dst[i] -= static_cast<float>(mean);
        var += static_cast<double>(dst[i]) * dst[i];
    }
    double sd = sqrt(var / n);
    if (sd < 1e-6)
        sd = 1e-6;
    for (int i = 0; i < n; i++)
        dst[i] = static_cast<float>(dst[i] / sd);
}

double quality(const uint8_t *gray, double *outStd) {
    const int n = static_cast<int>(kPixelCount);
    const int w = static_cast<int>(kImageWidth);
    const int h = static_cast<int>(kImageHeight);
    std::vector<float> bp(static_cast<size_t>(n), 0.0f);
    bandpass(gray, bp.data(), w, h);

    double m = 0;
    for (int i = 0; i < n; i++)
        m += bp[static_cast<size_t>(i)];
    m /= n;
    double v = 0;
    for (int i = 0; i < n; i++) {
        double d = bp[static_cast<size_t>(i)] - m;
        v += d * d;
    }
    double sd = sqrt(v / n);
    if (outStd) *outStd = sd;

    const int B = 16, S = 8;
    int total = 0, good = 0;
    double cohGood = 0;
    double sx = 0, sy = 0;
    for (int by = 0; by + B <= h; by += S) {
        for (int bx = 0; bx + B <= w; bx += S) {
            double Jxx = 0, Jyy = 0, Jxy = 0;
            for (int y = by + 1; y < by + B - 1; y++) {
                for (int x = bx + 1; x < bx + B - 1; x++) {
                    double gx = (bp[static_cast<size_t>(y) * w + x + 1] - bp[static_cast<size_t>(y) * w + x - 1]) / 2.0;
                    double gy = (bp[static_cast<size_t>(y + 1) * w + x] - bp[static_cast<size_t>(y - 1) * w + x]) / 2.0;
                    Jxx += gx * gx;
                    Jyy += gy * gy;
                    Jxy += gx * gy;
                }
            }
            total++;
            double tr = Jxx + Jyy;
            if (tr < 1e-6) continue;
            double det = Jxx * Jyy - Jxy * Jxy;
            double disc = sqrt(fmax(0.0, tr * tr / 4 - det));
            double l1 = tr / 2 + disc, l2 = tr / 2 - disc;
            double coh = (l1 + l2) > 0 ? (l1 - l2) / (l1 + l2) : 0;
            double energy = sqrt(tr);
            double theta = 0.5 * atan2(2 * Jxy, Jxx - Jyy);
            sx += cos(2 * theta) * energy;
            sy += sin(2 * theta) * energy;
            if (coh > 0.55 && energy > 4.0) {
                good++;
                cohGood += coh;
            }
        }
    }
    double cov = total ? static_cast<double>(good) / total : 0;
    double coh = good ? cohGood / good : 0;
    double R = (fabs(sx) + fabs(sy)) > 1e-9 ? hypot(sx, sy) / static_cast<double>(total ? total : 1) : 0;

    double sStd = fmin(1.0, sd / 16.0);
    double sCoh = fmin(1.0, fmax(0.0, (coh - 0.50) / 0.35));
    double sCov = fmin(1.0, cov / 0.70);
    double sOri = fmin(1.0, fmax(0.0, (R - 0.20) / 0.55));
    return 0.30 * sStd + 0.25 * sCoh + 0.30 * sCov + 0.15 * sOri;
}

MatchResult matchWide(const float *tpl, const float *prb) {
    MatchResult best {};
    const int w = static_cast<int>(kImageWidth);
    const int h = static_cast<int>(kImageHeight);
    if (w < 40 || h < 40)
        return best;

    const int n = w * h;
    const int hw = w / 2, hh = h / 2, hn = hw * hh;
    std::vector<float> dt(static_cast<size_t>(hn));
    std::vector<float> dp(static_cast<size_t>(hn));
    std::vector<float> rot(static_cast<size_t>(n));
    std::vector<float> nt(static_cast<size_t>(n));
    std::vector<float> np(static_cast<size_t>(n));
    std::vector<uint8_t> mask(static_cast<size_t>(n));

    normalizePair(tpl, prb, w, h, nt.data(), np.data());
    tpl = nt.data();
    prb = np.data();

    downsample2(tpl, dt.data(), w, h);
    downsample2(prb, dp.data(), w, h);

    const int ROTS[] = {-16, -12, -8, -4, 0, 4, 8, 12, 16};
    const int NROT = static_cast<int>(sizeof(ROTS) / sizeof(ROTS[0]));
    const int CRANGE = 12;
    const int minOvH = (hn * 45) / 100;

    double rotScore[16] = {0};
    int rotDx[16] = {0}, rotDy[16] = {0};

    for (int ri = 0; ri < NROT; ri++) {
        rotateImage(dp.data(), rot.data(), mask.data(), hw, hh, ROTS[ri]);
        for (int dy = -CRANGE; dy <= CRANGE; dy += 2) {
            for (int dx = -CRANGE; dx <= CRANGE; dx += 2) {
                int cnt = 0;
                double sc = corrShift(dt.data(), rot.data(), mask.data(), hw, hh, dx, dy, &cnt);
                if (cnt < minOvH) continue;
                if (sc > rotScore[ri]) {
                    rotScore[ri] = sc;
                    rotDx[ri] = dx;
                    rotDy[ri] = dy;
                }
            }
        }
    }

    int order[16];
    for (int i = 0; i < NROT; i++)
        order[i] = i;
    for (int i = 0; i < NROT; i++) {
        for (int j = i + 1; j < NROT; j++) {
            if (rotScore[order[j]] > rotScore[order[i]]) {
                int t = order[i];
                order[i] = order[j];
                order[j] = t;
            }
        }
    }

    const int minOv = (n * 60) / 100;
    MatchResult fine {};
    for (int a = 0; a < 3; a++) {
        int ri = order[a];
        if (rotScore[ri] <= 0) continue;
        int cx = rotDx[ri] * 2, cy = rotDy[ri] * 2;
        for (int da = -3; da <= 3; da++) {
            double th = ROTS[ri] + da;
            rotateImage(prb, rot.data(), mask.data(), w, h, th);
            for (int dy = -6; dy <= 6; dy++) {
                for (int dx = -6; dx <= 6; dx++) {
                    int cnt = 0;
                    double sc = corrShift(tpl, rot.data(), mask.data(), w, h, cx + dx, cy + dy, &cnt);
                    if (cnt < minOv) continue;
                    if (sc > fine.score) {
                        fine.score = sc;
                        fine.rot = th;
                        fine.dx = cx + dx;
                        fine.dy = cy + dy;
                        fine.overlap = cnt;
                    }
                }
            }
        }
    }

    for (int k = -2; k <= 2; k++) {
        double th = fine.rot + 0.5 * k;
        rotateImage(prb, rot.data(), mask.data(), w, h, th);
        int cnt = 0;
        double sc = corrShift(tpl, rot.data(), mask.data(), w, h, fine.dx, fine.dy, &cnt);
        if (cnt < minOv) continue;
        if (sc > fine.score) {
            fine.score = sc;
            fine.rot = th;
            fine.overlap = cnt;
        }
    }
    best = fine;
    return best;
}

} // namespace ntid_elan70
