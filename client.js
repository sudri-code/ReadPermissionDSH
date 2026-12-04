window.__ModuleLoader__.load({
  id: '@local/dsh-read-confinement',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const ENTRY = 'read-confinement'
    const NS = 'read-confinement'

    // Kept identical to DEFAULT_DENY_ROOTS in lib/config.js; an empty stored
    // list means these are in force, so the page must show them to be honest.
    const DEFAULT_DENY_ROOTS = [
      '~/.ssh',
      '~/.dsh',
      '~/.aws',
      '~/.azure',
      '~/.config/gcloud',
      '~/.kube',
      '~/.gnupg',
      '~/.docker',
      '~/.netrc',
      '~/.npmrc',
      '~/.pypirc',
      '~/.git-credentials',
      '~/.config/gh',
      '~/.password-store',
      '~/.config/op',
      '~/Library/Keychains',
      '~/.local/share/keyrings',
      '~/Library/Messages',
    ]

    const dict = {
      en: {
        nav: 'Read confinement',
        intro: 'Reads outside the workspace ask first. Protected roots are refused before any prompt.',
        readable: 'Readable roots',
        protected: 'Protected roots',
        emptyReadable: 'Readable roots are not customised: the workspace, temp areas and the install directory are readable.',
        emptyProtected: 'Showing the default protected roots; removing one writes the remaining list.',
        add: 'Add',
        remove: 'Remove',
        reset: 'Reset to defaults',
        placeholder: '~/Documents or /opt/shared',
        note: 'Changes apply immediately. A protected root wins over a readable one.',
        saved: 'Saved',
        failed: 'Not saved',
        invalid: 'Enter an absolute path or one starting with ~/',
        defaults: 'default',
      },
      ru: {
        nav: 'Ограничение чтения',
        intro: 'Чтение вне рабочей области спрашивает разрешение. Защищённые каталоги запрещены без вопросов.',
        readable: 'Разрешённые каталоги',
        protected: 'Защищённые каталоги',
        emptyReadable: 'Список не настроен: читаются рабочая область, временные каталоги и каталог установки.',
        emptyProtected: 'Показаны защищённые каталоги по умолчанию; удаление одного запишет оставшийся список.',
        add: 'Добавить',
        remove: 'Убрать',
        reset: 'Сбросить к умолчанию',
        placeholder: '~/Documents или /opt/shared',
        note: 'Изменения применяются сразу. Защищённый каталог важнее разрешённого.',
        saved: 'Сохранено',
        failed: 'Не сохранено',
        invalid: 'Введите абсолютный путь или путь, начинающийся с ~/',
        defaults: 'по умолчанию',
      },
      zh: {
        nav: '读取限制',
        intro: '工作区之外的读取需要先确认。受保护的目录会在询问之前直接拒绝。',
        readable: '可读目录',
        protected: '受保护目录',
        emptyReadable: '未自定义：可读取工作区、临时目录和安装目录。',
        emptyProtected: '显示默认的受保护目录；移除一个会写入剩余的列表。',
        add: '添加',
        remove: '移除',
        reset: '恢复默认',
        placeholder: '~/Documents 或 /opt/shared',
        note: '修改立即生效。受保护的目录优先于可读目录。',
        saved: '已保存',
        failed: '未保存',
        invalid: '请输入绝对路径或以 ~/ 开头的路径',
        defaults: '默认',
      },
    }

    let api

    function looksValid(path) {
      return typeof path === 'string' && path.length > 0 && (path.startsWith('/') || path.startsWith('~/'))
    }

    function RootList(props) {
      const [draft, setDraft] = React.useState('')
      const [note, setNote] = React.useState('')
      const t = api.t
      const rows = props.roots.map((root) =>
        h('li', {
          key: root,
          style: { display: 'flex', alignItems: 'center', gap: '8px', padding: '4px 0' },
        },
        h('code', { style: { flex: '1', overflowWrap: 'anywhere' } }, root),
        props.isDefault ? h('span', { style: { fontSize: '11px', opacity: 0.55 } }, t('defaults')) : null,
        h('button', {
          type: 'button',
          onClick: () => { void props.change(props.roots.filter((entry) => entry !== root)) },
          title: t('remove'),
        }, t('remove'))),
      )

      const submit = () => {
        const candidate = draft.trim()
        if (!looksValid(candidate)) { setNote(t('invalid')); return }
        if (props.roots.includes(candidate)) { setDraft(''); return }
        setNote('')
        setDraft('')
        void props.change([...props.roots, candidate])
      }

      return h('section', { style: { margin: '16px 0' } },
        h('h3', { style: { margin: '0 0 4px', fontSize: '13px', fontWeight: 600 } }, props.title),
        h('p', { style: { margin: '0 0 8px', opacity: 0.7, fontSize: '12px' } }, props.hint),
        rows.length > 0 ? h('ul', { style: { margin: 0, padding: 0, listStyle: 'none' } }, rows) : null,
        h('div', { style: { display: 'flex', gap: '8px', marginTop: '8px', flexWrap: 'wrap' } },
          h('input', {
            type: 'text',
            value: draft,
            placeholder: t('placeholder'),
            onChange: (event) => setDraft(event.target.value),
            onKeyDown: (event) => { if (event.key === 'Enter') submit() },
            style: { flex: '1 1 220px', minWidth: '160px' },
          }),
          h('button', { type: 'button', onClick: submit }, t('add')),
          h('button', { type: 'button', onClick: () => { void props.change([]) }, title: t('reset') }, t('reset'))),
        note === '' ? null : h('p', { style: { margin: '6px 0 0', fontSize: '12px', opacity: 0.8 } }, note),
      )
    }

    function Section() {
      const [snapshot, setSnapshot] = React.useState(() => api.form.getSnapshot())
      const [status, setStatus] = React.useState('')
      React.useEffect(() => api.form.subscribe(() => setSnapshot(api.form.getSnapshot())), [])

      const value = snapshot.value ?? {}
      const ready = snapshot.value !== undefined
      const storedRead = Array.isArray(value.readRoots) ? value.readRoots : []
      const storedDeny = Array.isArray(value.denyRoots) ? value.denyRoots : []
      // An empty list means "no override": show what is actually enforced.
      const readRoots = storedRead
      const denyRoots = storedDeny.length > 0 ? storedDeny : DEFAULT_DENY_ROOTS
      const t = api.t

      const change = async (field, next) => {
        const accepted = await api.form.set(field, next)
        setStatus(accepted ? t('saved') : t('failed'))
      }

      return h('div', { style: { padding: '4px 0', maxWidth: '640px' } },
        h('p', { style: { margin: '0 0 4px', fontSize: '12px', opacity: 0.8 } }, t('intro')),
        h('p', { style: { margin: 0, fontSize: '12px', opacity: 0.6 } }, t('note')),
        ready ? h('div', null,
          h(RootList, {
            title: t('readable'),
            hint: readRoots.length === 0 ? t('emptyReadable') : '',
            roots: readRoots,
            isDefault: false,
            change: (next) => change('readRoots', next),
          }),
          h(RootList, {
            title: t('protected'),
            hint: storedDeny.length === 0 ? t('emptyProtected') : '',
            roots: denyRoots,
            isDefault: storedDeny.length === 0,
            change: (next) => change('denyRoots', next),
          }),
        ) : null,
        status === '' ? null : h('p', { style: { margin: '8px 0 0', fontSize: '12px', opacity: 0.7 } }, status),
      )
    }

    return {
      inject: ['slots', 'locale', 'configForms'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, dict), 'rc: dictionaries')
        const t = ctx.locale.bind(NS)
        const form = ctx.configForms.get(ENTRY)
        api = { form, t }
        // Only offer the page while the Host actually serves this namespace.
        // A plugin that refused to start (a non-macOS host, a bad config) has
        // no form, and an empty settings section would be a lie.
        ctx.effect(() => ctx.configForms.whileServed([ENTRY], () =>
          ctx.slots.inject('settings.section', () => ctx.slots.register({
            name: 'settings.section',
            id: ENTRY,
            order: 55,
            label: () => t('nav'),
            locale: NS,
          }, Section))), 'rc: settings section')
      },
    }
  },
})
