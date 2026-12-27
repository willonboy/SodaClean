# 远端配置

## 推荐应用配置

`recommended-apps.json` 用于在 iOS 端“更多工具”页面顶部展示推荐应用，默认访问仓库配置：

```text
https://raw.githubusercontent.com/willonboy/SodaClean/master/config/recommended-apps.json
```

与 `app-names.json` 相同，主地址与 jsDelivr 镜像会并行请求，优先使用最先返回的有效配置：

```text
https://raw.githubusercontent.com/willonboy/SodaClean/master/config/recommended-apps.json
https://gcore.jsdelivr.net/gh/willonboy/SodaClean@master/config/recommended-apps.json
https://jsdelivr.b-cdn.net/gh/willonboy/SodaClean@master/config/recommended-apps.json
https://cdn.jsdelivr.net/gh/willonboy/SodaClean@master/config/recommended-apps.json
```

配置文件格式：

```json
{
  "schemaVersion": 1,
  "updatedAt": "2026-12-26",
  "source": "https://github.com/willonboy/SodaClean/blob/master/config/recommended-apps.json",
  "apps": [
    {
      "id": "demo.app",
      "name": "示例应用",
      "description": "推荐的简短说明",
      "icon_url": "https://example.com/icon.png",
      "store_url": "https://apps.apple.com/app/id0000000000"
    }
  ]
}
```

- `schemaVersion` 固定为 `1`，`updatedAt` 为 `yyyy-MM-dd`。
- `apps` 最多 200 条，可以为空；为空、未配置或请求失败且无缓存时不显示“更多App”区块。
- 每条只允许 `id`、`name`、`description`、`icon_url`、`store_url` 字段；`id` 与 `name` 必填且 `id` 不可重复，`store_url` 必须是 `http`/`https` 链接，`icon_url` 可选。
- 条目按数组顺序展示，点击条目会打开对应的商店链接。
- iOS 启动时拉取并缓存成功结果 24 小时、内存缓存 10 分钟；请求失败时回退到本地缓存。

## 应用显示名称配置

`app-names.json` 用于动态更新 App 显示名称，iOS 与 macOS 两端默认都会请求：

```text
https://raw.githubusercontent.com/willonboy/SodaClean/master/config/app-names.json
```

主地址与镜像会并行请求，优先使用最先返回的有效配置：

```text
https://raw.githubusercontent.com/willonboy/SodaClean/master/config/app-names.json
https://gcore.jsdelivr.net/gh/willonboy/SodaClean@master/config/app-names.json
https://jsdelivr.b-cdn.net/gh/willonboy/SodaClean@master/config/app-names.json
https://cdn.jsdelivr.net/gh/willonboy/SodaClean@master/config/app-names.json
```

配置文件格式：

```json
{
  "schemaVersion": 1,
  "updatedAt": "2026-12-21",
  "source": "https://github.com/willonboy/SodaClean/blob/master/config/app-names.json",
  "names": {
    "com.tencent.xin": "微信"
  }
}
```

- `schemaVersion` 固定为 `1`，`updatedAt` 为 `yyyy-MM-dd`。
- `names` 的键必须是已转小写的 Bundle ID，值必须是非空显示名称，最多 5000 条。
- 查找时优先精确匹配，其次按最长 Bundle ID 前缀匹配（支持 `key.xxx` 与 `key-xxx` 形式，`group.` 前缀会被剥离）。
- 两端都会缓存成功结果 24 小时、内存缓存 10 分钟；手动刷新会强制重新拉取，刷新失败时回退缓存，再回退 App 内置名称表。
- 显示名称优先级为：系统返回的本地化应用名 > 远端配置 > App 内置名称表 > Bundle ID > UUID。
- 远端配置用于补全系统未返回名称的 App；更新 `app-names.json` 即可动态调整显示名称，无需发版。
