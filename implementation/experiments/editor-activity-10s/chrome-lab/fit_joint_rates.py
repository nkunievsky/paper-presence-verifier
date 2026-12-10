"""Fit the SWELL Poisson-lognormal emissions and export offline count likelihoods.

Run with OPENBLAS_NUM_THREADS=1 python fit_joint_rates.py. The input histogram is
produced by fit_swell.py. Covariances refer to log rates per observation window.
"""
from itertools import combinations
import json
from pathlib import Path

import numpy as np
from scipy.optimize import brentq, minimize, minimize_scalar
from scipy.special import ndtri, pdtr, pdtrc
from scipy.stats import qmc

HERE = Path(__file__).resolve().parent
# Exact counts up to two. Group larger counts to control rare cell sizes.
CUTS = np.array([0, 1, 2, 5, 14, 39])
K = len(CUTS) + 1
PAIRS = list(combinations(range(4), 2))
RATES = [1, .01, .05, .10]


def normal_nodes(dim, power, seed):
    u = qmc.Sobol(dim, scramble=True, seed=seed).random_base2(power)
    return ndtri(u)


def probabilities(rate):
    cdf = pdtr(CUTS, rate[:, None])
    sf = pdtrc(CUTS, rate[:, None])
    # Use survival differences in the right tail to retain small probabilities.
    middle = np.where(cdf[:, :-1] < .5, np.diff(cdf), -np.diff(sf))
    return np.column_stack((cdf[:, 0], middle, sf[:, -1]))


def loss(counts, probs):
    used = counts > 0
    return -(counts[used] * np.log(np.maximum(probs[used], 1e-300))).sum()


def correlation(values):
    matrix = np.eye(4)
    for (i, j), value in zip(PAIRS, values):
        matrix[i, j] = matrix[j, i] = value
    return matrix


def fit(data):
    rows = np.array(data['joint'])
    counts, frequencies = rows[:, :4], rows[:, 4] / data['n']
    means = frequencies @ counts
    groups = np.searchsorted(CUTS, counts)
    nodes = normal_nodes(2, 14, 503)
    x, y = nodes.T
    sd = []
    for i, mean in enumerate(means):
        obs = np.bincount(groups[:, i], frequencies, minlength=K)

        def marginal_loss(s):
            return loss(obs, probabilities(mean * np.exp(s*x - s*s/2)).mean(axis=0))

        opt = minimize_scalar(marginal_loss, bounds=(.05, 4), method='bounded')
        if not opt.success:
            raise RuntimeError(opt.message)
        sd.append(opt.x)
    sd = np.array(sd)
    mu = np.log(means) - sd**2/2
    raw = []
    for i, j in PAIRS:
        obs = np.bincount(K*groups[:, i] + groups[:, j], frequencies, minlength=K*K).reshape(K, K)
        first = probabilities(np.exp(mu[i] + sd[i]*x))

        def pair_loss(r):
            z = r*x + np.sqrt(1-r*r)*y
            second = probabilities(np.exp(mu[j] + sd[j]*z))
            return loss(obs, first.T @ second / len(x))

        opt = minimize_scalar(pair_loss, bounds=(-.995, .995), method='bounded')
        if not opt.success:
            raise RuntimeError(opt.message)
        raw.append(opt.x)
    # Nearest feasible correlation matrix in squared off-diagonal distance.
    target = np.array(raw)
    opt = minimize(lambda v: np.sum((v-target)**2), np.zeros(6), method='SLSQP',
                   bounds=[(-.999, .999)]*6, constraints=[dict(type='ineq',
                   fun=lambda v: np.linalg.eigvalsh(correlation(v))[0] - .001)],
                   options=dict(ftol=1e-13, maxiter=300))
    if not opt.success:
        raise RuntimeError(opt.message)
    corr = correlation(opt.x)
    return dict(mean=means.tolist(), mu=mu.tolist(), sd=sd.tolist(), correlation=corr.tolist(),
                rawPairCorrelations=raw, covariance=(sd[:, None]*corr*sd).tolist())


def rate_nodes(params, power, seed):
    # Mix ordinary and wide Gaussian proposals to resolve rare count cells.
    base = normal_nodes(4, power, seed)
    base[len(base)//2:] *= 2.5
    weights = 1 / (.5 + .5 / 2.5**4 * np.exp(.5*(1-2.5**-2)*np.sum(base**2, axis=1)))
    weights /= weights.sum()
    z = base @ np.linalg.cholesky(params['covariance']).T
    return np.exp(np.array(params['mu']) + z), weights


def calibrate_shared_silence(params, nodes, observed):
    # Keep the fitted covariance. On the count branch raise all four mean
    # rates by 1/(1-pi), preserving the observed unconditional action means.
    totals = [(rates.sum(axis=1), weights) for rates, weights in nodes]
    def residual(pi):
        quiet = np.mean([weights @ np.exp(-total/(1-pi)) for total, weights in totals])
        return pi + (1-pi)*quiet - observed

    pi = brentq(residual, 0., observed, xtol=1e-14)
    params['sharedSilence'] = pi
    params['mu'] = (np.array(params['mu']) - np.log1p(-pi)).tolist()
    return pi


def emission_tables(rates, weights, pi):
    out = {}
    for scale in RATES:
        joint = np.zeros((K*K, K*K))
        for start in range(0, len(rates), 8192):
            batch = rates[start:start+8192]
            p = [probabilities(scale*column) for column in batch.T]
            left = (p[0][:, :, None]*p[1][:, None, :]).reshape(-1, K*K)
            right = (p[2][:, :, None]*p[3][:, None, :]).reshape(-1, K*K)
            joint += (weights[start:start+len(batch), None]*left).T @ right
        table = (1-pi)*joint.flatten()
        table[0] += pi
        assert np.all(table > 0) and abs(table.sum()-1) < 1e-11
        out[str(round(100*scale))] = table
    return out


if __name__ == '__main__':
    empirical = json.loads((HERE/'swell-parameters.js').read_text().split(' = ', 1)[1].strip().removesuffix(';'))
    result = dict(cuts=CUTS.tolist(), widths={})
    for width, data in empirical['widths'].items():
        params = fit(data)
        params['cholesky'] = np.linalg.cholesky(params['covariance']).tolist()
        nodes = [rate_nodes(params, 18, seed) for seed in (730, 731)]
        observed = next(row[4]/data['n'] for row in data['joint'] if not any(row[:4]))
        pi = calibrate_shared_silence(params, nodes, observed)
        first, second = [emission_tables(rates/(1-pi), weights, pi) for rates, weights in nodes]
        params['emissions'] = {}
        for scale, p in first.items():
            q = second[scale]
            print(width, scale, 'replicate total variation', np.abs(p-q).sum()/2)
            params['emissions'][scale] = [float(f'{v:.10g}') for v in (p+q)/2]
        assert abs(params['emissions']['100'][0] - observed) < 1e-9
        print(width, 'shared silence', pi, 'observed and fitted', observed, params['emissions']['100'][0], flush=True)
        result['widths'][width] = params
    (HERE/'joint-rate-parameters.js').write_text('const JOINT_RATES = '+json.dumps(result,separators=(',', ':'))+';\n')
