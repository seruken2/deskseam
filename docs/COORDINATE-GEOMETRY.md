# Coordinate Geometry & Grounding Calibration Mathematics

## 1. Resolving the 720p `factor=32` Banker's Rounding Divergence

Qwen3-VL / Patch-16 processors run Python's built-in `round()`, which implements IEEE-754 round-half-to-even:
$$\frac{720}{32} = 22.5 \implies \text{round\_half\_to\_even}(22.5) = 22 \implies H_{\text{in}} = 22 \times 32 = 704$$

A standard JavaScript implementation calling `Math.round(22.5)` produces `23 -> 736` — a **32px (4.4%) silent vertical distortion** on every 720p capture. DeskSeam implements identical `roundHalfToEven` (`round_half_to_even`) and ties default `maxPixels` directly to $1280 \times \text{factor}^2$ across both languages.

## 2. 2-Pass Coarse-to-Fine RoI Zoom

For 4K displays ($3840 \times 2160$), single-pass downsampling merges $18\times 18\text{ px}$ IDE/CAD controls below half a patch width. Pass 1 predicts coarse center $(x_c, y_c)$; DeskSeam clamps an aspect-clean $512 \times 512$ native crop $[x_1, x_2] \times [y_1, y_2]$ within framebuffer bounds and re-runs Pass 2 at native $1{:}1$ pixel resolution:
$$x_{\text{full}} = x_1 + \text{clip}_{[0, W_c]}\!\left(\text{local}(x_{\text{fine}})\right)$$

## 3. Signed Multi-Monitor Virtual Desktop Topology

Monitors live in a virtual coordinate union $\{m_k = (x_k, y_k, w_k, h_k)\}$ where secondary displays placed left or above primary contain negative coordinates ($x_k < 0$ or $y_k < 0$). Bounds checking tests containment inside $\bigcup_k m_k$ instead of rejecting $x < 0$.

## 4. GUI-G2 Anisotropic 2D Gaussian + Post-Std GRPO Advantage Invariance

For ground-truth target box $(c_x, c_y, w, h)$ with $\sigma_x = \max(\sigma_{\min}, \alpha w), \sigma_y = \max(\sigma_{\min}, \alpha h)$:
$$R_{\text{Gaussian}}(x, y) = \exp\!\left(-\frac{1}{2}\left[\left(\frac{x - c_x}{\sigma_x}\right)^2 + \left(\frac{y - c_y}{\sigma_y}\right)^2\right]\right)$$

When applying tiny-icon difficulty weight $w_{\text{diff}}$ to GRPO group advantages, scaling rewards *before* standard-deviation normalization algebraically cancels:
$$\frac{w_{\text{diff}} r_i - \overline{w_{\text{diff}} r}}{\operatorname{std}(w_{\text{diff}} r)} = \frac{r_i - \bar{r}}{\operatorname{std}(r)}$$
DeskSeam either computes unscaled Dr. GRPO advantages $(r_i - \bar{r}) \cdot w_{\text{diff}}$ or multiplies $w_{\text{diff}}$ strictly **after** std normalization.
