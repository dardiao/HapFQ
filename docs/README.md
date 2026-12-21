# HapFQ 官网（静态站）

纯静态 HTML/CSS/JS，无构建链。中文主页 `index.html`，英文主页 `en.html`，资源在 `assets/`。

## 本地预览

```bash
cd hapfq-site && python3 -m http.server 8000
# 打开 http://127.0.0.1:8000
```

## 启用 GitHub Pages（二选一）

### 方式 A：放进 HapFQ 仓库 docs/

1. 把本目录全部文件复制到 HapFQ 仓库的 `docs/` 下，提交推送到 main。
2. 仓库 Settings → Pages → Build and deployment → Source 选 **Deploy from a branch**，Branch 选 `main`，文件夹选 `/docs`，Save。
3. 等一两分钟，站点地址为 `https://dardiao.github.io/HapFQ/`。

### 方式 B：独立仓库

1. 新建仓库（如 `hapfq-site`），把本目录文件放到仓库根目录，推送 main。
2. Settings → Pages → Source 选 **Deploy from a branch**，Branch `main`、文件夹 `/ (root)`。
3. 站点地址为 `https://dardiao.github.io/hapfq-site/`；若仓库名用 `dardiao.github.io`，地址为 `https://dardiao.github.io/`。

## 自定义域名（可选）

1. 在站点根目录（方式 A 为 `docs/`）新增 `CNAME` 文件，内容一行写域名，如 `hapfq.example.com`。
2. 域名 DNS 加一条 CNAME 记录指向 `dardiao.github.io`。
3. Settings → Pages → Custom domain 填同一域名，等校验通过后勾选 Enforce HTTPS。

## 维护

- 改文案直接编辑 `index.html` / `en.html`，两边同步。
- 截图放 `assets/`，页面里用相对路径引用。
- 下载按钮链 GitHub Releases latest，版本更新不用改站。
