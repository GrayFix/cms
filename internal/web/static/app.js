// Подтверждение опасных действий. Файл подключён с defer и не блокирует
// отрисовку; CSP разрешает только собственные скрипты.
document.addEventListener('submit', function (event) {
  var form = event.target;
  if (!form.matches || !form.matches('form[data-confirm]')) {
    return;
  }
  var message = form.getAttribute('data-confirm');
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

// Форма issuer: directory URL нужен только для custom ACME / step-ca.
(function () {
  var type = document.getElementById('issuer-type');
  var field = document.getElementById('issuer-directory-field');
  var input = document.getElementById('issuer-directory-url');
  if (!type || !field || !input) {
    return;
  }

  function syncDirectoryField() {
    var custom = type.value === 'custom_acme' || type.value === 'stepca';
    field.hidden = !custom;
    input.required = custom;
  }

  syncDirectoryField();
  type.addEventListener('change', syncDirectoryField);
})();

// Форма выпуска: список issuer'ов зависит от организации выбранной команды.
// Перезагружаем страницу, сохраняя команду и введённые домены.
(function () {
  var team = document.getElementById('certificate-team');
  if (!team) {
    return;
  }
  team.addEventListener('change', function () {
    var option = team.options[team.selectedIndex];
    var orgID = option ? option.getAttribute('data-org-id') : '';
    if (!orgID) {
      return;
    }
    var url = new URL('/certificates/new', window.location.origin);
    url.searchParams.set('org_id', orgID);
    url.searchParams.set('team_id', team.value);
    var domains = document.querySelector('input[name="domains"]');
    if (domains && domains.value.trim() !== '') {
      url.searchParams.set('domains', domains.value);
    }
    window.location.assign(url.pathname + url.search);
  });
})();

// Клиентские фильтры таблиц: одно поле ищет по нескольким основным колонкам.
// Если полей несколько, они объединяются по логическому И.
(function () {
  document.querySelectorAll('form[data-table-filters]').forEach(function (form) {
    var card = form.closest('.card');
    if (!card) {
      return;
    }
    var tables = card.querySelectorAll('table[data-filterable]');
    if (!tables.length) {
      return;
    }
    var fields = Array.prototype.slice.call(form.querySelectorAll('[data-filter-cols], [data-filter-col]'));

    function cellText(cell) {
      if (!cell) {
        return '';
      }
      var filterValues = cell.querySelectorAll('[data-filter-value]');
      if (filterValues.length) {
        return Array.prototype.map.call(filterValues, function (item) {
          return item.getAttribute('data-filter-value') || '';
        }).join(' ').toLowerCase();
      }
      return cell.textContent.toLowerCase();
    }

    function matches(field, row) {
      var query = field.value.trim().toLowerCase();
      if (!query) {
        return true;
      }
      var raw = field.getAttribute('data-filter-cols');
      if (!raw) {
        raw = field.getAttribute('data-filter-col');
      }
      if (!raw) {
        return true;
      }
      var columns = raw.split(',');
      return columns.some(function (column) {
        var index = parseInt(column, 10);
        return cellText(row.children[index]).indexOf(query) !== -1;
      });
    }

    function applyFilters() {
      tables.forEach(function (table) {
        table.querySelectorAll('tbody tr').forEach(function (row) {
          var visible = fields.every(function (field) {
            return matches(field, row);
          });
          row.hidden = !visible;
        });
      });
    }

    form.addEventListener('submit', function (event) {
      event.preventDefault();
    });
    fields.forEach(function (field) {
      field.addEventListener('input', applyFilters);
      field.addEventListener('change', applyFilters);
    });
    form.addEventListener('reset', function () {
      window.setTimeout(applyFilters, 0);
    });
    applyFilters();
  });
})();

// Фильтр аудита сертификата применяется при изменении дат.
(function () {
  var form = document.querySelector('form.audit-filter');
  if (!form) {
    return;
  }
  form.querySelectorAll('input').forEach(function (input) {
    input.addEventListener('change', function () {
      form.submit();
    });
  });
})();

// Фильтр сертификатов применяется без кнопки «Показать».
(function () {
  var form = document.querySelector('form.filter-form');
  if (!form) {
    return;
  }

  var timer = null;

  function submit() {
    if (timer) {
      window.clearTimeout(timer);
      timer = null;
    }
    form.submit();
  }

  form.querySelectorAll('input, select').forEach(function (field) {
    field.addEventListener('input', function () {
      if (timer) {
        window.clearTimeout(timer);
      }
      timer = window.setTimeout(submit, 350);
    });
    field.addEventListener('change', submit);
  });
})();

// Диалог редактирования организации/команды.
(function () {
  var dialog = document.getElementById('edit-dialog');
  var form = document.getElementById('edit-form');
  var title = document.getElementById('edit-title');
  var input = document.getElementById('edit-name');
  var returnInput = document.getElementById('edit-return');
  if (!dialog || !form || !title || !input || typeof dialog.showModal !== 'function') {
    return;
  }

  document.querySelectorAll('.js-edit').forEach(function (button) {
    button.addEventListener('click', function () {
      form.setAttribute('action', button.getAttribute('data-edit-action'));
      title.textContent = button.getAttribute('data-edit-title');
      input.value = button.getAttribute('data-edit-name');
      if (returnInput) {
        returnInput.value = button.getAttribute('data-edit-return') || '';
      }
      dialog.showModal();
      input.focus();
      input.select();
    });
  });

  dialog.querySelectorAll('[data-close-dialog]').forEach(function (button) {
    button.addEventListener('click', function () {
      dialog.close();
    });
  });

  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) {
      dialog.close();
    }
  });
})();

// Диалог создания организации.
(function () {
  var dialog = document.getElementById('create-dialog');
  if (!dialog || typeof dialog.showModal !== 'function') {
    return;
  }

  function openDialog() {
    dialog.showModal();
    var input = dialog.querySelector('input[name="name"]');
    if (input) {
      input.focus();
      input.select();
    }
  }

  document.querySelectorAll('.js-create-org').forEach(function (button) {
    button.addEventListener('click', openDialog);
  });

  dialog.querySelectorAll('[data-close-dialog]').forEach(function (button) {
    button.addEventListener('click', function () {
      dialog.close();
    });
  });

  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) {
      dialog.close();
    }
  });

  if (dialog.getAttribute('data-open') === 'true') {
    openDialog();
  }
})();

// Диалог удаления с подтверждением slug.
(function () {
  var dialog = document.getElementById('delete-dialog');
  var form = document.getElementById('delete-form');
  var title = document.getElementById('delete-title');
  var warning = document.getElementById('delete-warning');
  var input = document.getElementById('delete-slug');
  var submit = document.getElementById('delete-submit');
  var returnInput = document.getElementById('delete-return');
  var slugError = document.getElementById('delete-slug-error');
  if (!dialog || !form || !title || !warning || !input || !submit || typeof dialog.showModal !== 'function') {
    return;
  }

  var expected = '';

  function validateSlug() {
    var mismatch = input.value !== '' && input.value !== expected;
    input.classList.toggle('is-invalid', mismatch);
    if (slugError) {
      slugError.hidden = !mismatch;
    }
    submit.disabled = input.value !== expected;
  }

  document.querySelectorAll('.js-delete-danger').forEach(function (button) {
    button.addEventListener('click', function () {
      expected = button.getAttribute('data-delete-slug') || '';
      form.setAttribute('action', button.getAttribute('data-delete-action'));
      title.textContent = button.getAttribute('data-delete-title');
      warning.textContent = button.getAttribute('data-delete-warning') || '';
      if (returnInput) {
        returnInput.value = button.getAttribute('data-delete-return') || '';
      }
      input.value = '';
      input.placeholder = expected;
      input.classList.remove('is-invalid');
      if (slugError) {
        slugError.hidden = true;
      }
      submit.disabled = true;
      dialog.showModal();
      input.focus();
    });
  });

  input.addEventListener('input', validateSlug);

  dialog.querySelectorAll('[data-close-dialog]').forEach(function (button) {
    button.addEventListener('click', function () {
      dialog.close();
    });
  });

  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) {
      dialog.close();
    }
  });
})();

// Фильтр организаций и команд по части названия или slug.
(function () {
  var input = document.getElementById('organization-filter');
  if (!input) {
    return;
  }

  var rows = document.querySelectorAll('tr.tree-org');

  function applyFilter() {
    var query = input.value.trim().toLowerCase();
    rows.forEach(function (row) {
      var orgText = ((row.getAttribute('data-org-name') || '') + ' ' +
        (row.getAttribute('data-org-slug') || '')).toLowerCase();
      var orgMatch = query === '' || orgText.indexOf(query) !== -1;
      var teams = row.querySelectorAll('li[data-team-name]');
      var teamMatch = false;

      teams.forEach(function (team) {
        var teamText = ((team.getAttribute('data-team-name') || '') + ' ' +
          (team.getAttribute('data-team-slug') || '')).toLowerCase();
        var match = query === '' || orgMatch || teamText.indexOf(query) !== -1;
        team.hidden = !match;
        if (match) {
          teamMatch = true;
        }
      });

      row.hidden = query !== '' && !orgMatch && !teamMatch;
      var details = row.querySelector('details');
      if (details && query !== '' && (orgMatch || teamMatch)) {
        details.open = true;
      }
    });
  }

  input.addEventListener('input', applyFilter);
})();

(function () {
  var team = document.getElementById('certificate-team');
  var domains = document.getElementById('certificate-domains');
  if (!team || !domains) {
    return;
  }

  function syncDomainHints() {
    var list = document.getElementById('domains-' + team.value);
    if (list) {
      domains.setAttribute('list', list.id);
    } else {
      domains.removeAttribute('list');
    }
  }

  syncDomainHints();
  team.addEventListener('change', syncDomainHints);
})();

// Диалоги продления раньше срока и отзыва сертификата.
(function () {
  var renewDialog = document.getElementById('renew-dialog');
  if (renewDialog) {
    document.querySelectorAll('form.js-renew').forEach(function (form) {
      form.addEventListener('submit', function (event) {
        if (form.getAttribute('data-renew-early') !== 'true') {
          return;
        }
        event.preventDefault();
        renewDialog.showModal();
      });
    });

    renewDialog.querySelectorAll('[data-close-dialog]').forEach(function (button) {
      button.addEventListener('click', function () {
        renewDialog.close();
      });
    });
    renewDialog.addEventListener('click', function (event) {
      if (event.target === renewDialog) {
        renewDialog.close();
      }
    });
    if (renewDialog.getAttribute('data-open') === 'true') {
      renewDialog.showModal();
    }
  }

  var revokeDialog = document.getElementById('revoke-dialog');
  var revokeButton = document.querySelector('.js-revoke');
  if (!revokeDialog || !revokeButton) {
    return;
  }
  revokeButton.addEventListener('click', function () {
    revokeDialog.showModal();
  });
  revokeDialog.querySelectorAll('[data-close-dialog]').forEach(function (button) {
    button.addEventListener('click', function () {
      revokeDialog.close();
    });
  });
  revokeDialog.addEventListener('click', function (event) {
    if (event.target === revokeDialog) {
      revokeDialog.close();
    }
  });
  if (revokeDialog.getAttribute('data-open') === 'true') {
    revokeDialog.showModal();
  }
})();

// Диалог удаления сертификата.
(function () {
  var dialog = document.getElementById('delete-cert-dialog');
  var button = document.querySelector('.js-delete-cert');
  if (!dialog || !button) {
    return;
  }
  button.addEventListener('click', function () {
    dialog.showModal();
  });
  dialog.querySelectorAll('[data-close-dialog]').forEach(function (item) {
    item.addEventListener('click', function () {
      dialog.close();
    });
  });
  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) {
      dialog.close();
    }
  });
  if (dialog.getAttribute('data-open') === 'true') {
    dialog.showModal();
  }
})();

// Диалог переноса импортированного сертификата.
(function () {
  var dialog = document.getElementById('move-dialog');
  var button = document.querySelector('.js-move');
  if (!dialog || !button) {
    return;
  }
  button.addEventListener('click', function () {
    dialog.showModal();
  });
  dialog.querySelectorAll('[data-close-dialog]').forEach(function (item) {
    item.addEventListener('click', function () {
      dialog.close();
    });
  });
  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) {
      dialog.close();
    }
  });
  if (dialog.getAttribute('data-open') === 'true') {
    dialog.showModal();
  }
})();

// Аудит: показываем 20 строк, остальные — вертикальным скроллом.
(function () {
  var wrap = document.querySelector('.audit-table-wrap');
  if (!wrap) {
    return;
  }
  var rows = wrap.querySelectorAll('tbody tr');
  var header = wrap.querySelector('thead');
  if (!header || rows.length <= 20) {
    return;
  }
  var height = header.offsetHeight + 20 * rows[0].offsetHeight;
  wrap.style.maxHeight = height + 'px';
})();

// Постраничный вывод версий сертификата: не более 5 на страницу.
(function () {
  var rows = Array.prototype.slice.call(document.querySelectorAll('[data-version-row]'));
  var info = document.getElementById('versions-page-info');
  var prev = document.getElementById('versions-prev');
  var next = document.getElementById('versions-next');
  if (!info || !prev || !next || rows.length <= 5) {
    return;
  }

  var page = 0;
  var pageSize = 5;
  var pages = Math.ceil(rows.length / pageSize);

  function render() {
    rows.forEach(function (row, index) {
      row.hidden = index < page * pageSize || index >= (page + 1) * pageSize;
    });
    info.textContent = (page + 1) + ' / ' + pages;
    prev.disabled = page === 0;
    next.disabled = page >= pages - 1;
  }

  prev.addEventListener('click', function () {
    if (page > 0) {
      page -= 1;
      render();
    }
  });
  next.addEventListener('click', function () {
    if (page < pages - 1) {
      page += 1;
      render();
    }
  });

  render();
})();

// Одноразовый показ PAT после создания и копирование значения.
(function () {
  var dialog = document.getElementById('token-created-dialog');
  if (!dialog) {
    return;
  }

  if (typeof dialog.showModal === 'function' && dialog.getAttribute('data-open') === 'true') {
    dialog.showModal();
  }

  dialog.querySelectorAll('[data-close-dialog]').forEach(function (button) {
    button.addEventListener('click', function () {
      dialog.close();
    });
  });

  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) {
      dialog.close();
    }
  });

  var copy = document.getElementById('token-copy');
  if (!copy) {
    return;
  }

  copy.addEventListener('click', function () {
    var value = copy.getAttribute('data-copy') || '';
    var label = copy.getAttribute('data-copied-label') || copy.textContent;

    function copied() {
      copy.title = label;
      copy.setAttribute('aria-label', label);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(copied, function () {});
      return;
    }

    var range = document.createRange();
    var target = document.getElementById('token-value');
    if (target) {
      range.selectNodeContents(target);
      var selection = window.getSelection();
      if (selection) {
        selection.removeAllRanges();
        selection.addRange(range);
      }
    }
  });
})();

// Форма deployment: показываем поля только выбранного типа цели.
// Без JS остаются видны все группы — сервер читает поля выбранного типа.
(function () {
  var form = document.querySelector('[data-deploy-form]');
  if (!form) {
    return;
  }
  var select = form.querySelector('[data-deploy-type]');
  if (!select) {
    return;
  }
  var groups = form.querySelectorAll('[data-target-group]');
  var autoDeploy = form.querySelector('[data-auto-deploy]');

  function syncTargetGroups() {
    groups.forEach(function (group) {
      group.hidden = group.getAttribute('data-target-group') !== select.value;
    });
    if (autoDeploy) {
      autoDeploy.hidden = select.value === 'pull';
      if (select.value === 'pull') {
        var checkbox = autoDeploy.querySelector('input[type="checkbox"]');
        if (checkbox) {
          checkbox.checked = false;
        }
      }
    }
  }

  syncTargetGroups();
  select.addEventListener('change', syncTargetGroups);

  var fingerprintButton = document.getElementById('ssh-fingerprint-btn');
  var fingerprintInput = form.querySelector('[name="ssh_host_key_fingerprint"]');
  var hostInput = form.querySelector('[name="ssh_host"]');
  var portInput = form.querySelector('[name="ssh_port"]');
  var fingerprintStatus = document.getElementById('ssh-fingerprint-status');
  var csrfInput = form.querySelector('[name="csrf"]');
  if (fingerprintButton && fingerprintInput && hostInput && csrfInput) {
    fingerprintButton.addEventListener('click', function () {
      if (!hostInput.value.trim()) {
        if (fingerprintStatus) {
          fingerprintStatus.textContent = hostInput.getAttribute('placeholder') || '';
        }
        return;
      }
      var payload = new URLSearchParams();
      payload.set('csrf', csrfInput.value);
      payload.set('host', hostInput.value.trim());
      payload.set('port', portInput ? portInput.value.trim() : '');
      if (fingerprintStatus) {
        fingerprintStatus.textContent = '...';
      }
      fetch('/deployments/ssh/fingerprint', {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: payload.toString()
      }).then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok) {
            throw new Error(data.error || response.status);
          }
          return data;
        });
      }).then(function (data) {
        fingerprintInput.value = data.fingerprint || '';
        if (fingerprintStatus) {
          fingerprintStatus.textContent = '';
        }
      }).catch(function (error) {
        if (fingerprintStatus) {
          fingerprintStatus.textContent = error.message;
        }
      });
    });
  }
})();

// Копирование ссылки на раздачу в буфер обмена.
(function () {
  var buttons = document.querySelectorAll('.js-copy-deployment');
  if (!buttons.length) {
    return;
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var input = document.createElement('textarea');
      input.value = text;
      input.setAttribute('readonly', '');
      input.style.position = 'fixed';
      input.style.opacity = '0';
      document.body.appendChild(input);
      input.select();
      try {
        if (!document.execCommand('copy')) {
          throw new Error('copy failed');
        }
        resolve();
      } catch (error) {
        reject(error);
      } finally {
        document.body.removeChild(input);
      }
    });
  }

  buttons.forEach(function (button) {
    button.addEventListener('click', function () {
      var path = button.getAttribute('data-copy-path');
      if (!path) {
        return;
      }
      copyText(window.location.origin + path).then(function () {
        var original = button.getAttribute('data-copy-label');
        var copied = button.getAttribute('data-copied-label');
        button.title = copied;
        button.setAttribute('aria-label', copied);
        window.setTimeout(function () {
          button.title = original;
          button.setAttribute('aria-label', original);
        }, 1500);
      }).catch(function () {
        // Без доступа к буферу оставляем ссылку в title.
        button.title = window.location.origin + path;
      });
    });
  });
})();

// Универсальное открытие/закрытие диалогов справочников.
(function () {
  document.querySelectorAll('[data-dialog-open]').forEach(function (button) {
    button.addEventListener('click', function () {
      var dialog = document.getElementById(button.getAttribute('data-dialog-open'));
      if (dialog) {
        dialog.showModal();
      }
    });
  });
  document.querySelectorAll('dialog [data-close-dialog]').forEach(function (button) {
    button.addEventListener('click', function () {
      var dialog = button.closest('dialog');
      if (dialog) {
        dialog.close();
      }
    });
  });
})();
(function () {
  var buttons = document.querySelectorAll('.js-copy-text');
  if (!buttons.length) {
    return;
  }
  buttons.forEach(function (button) {
    button.addEventListener('click', function () {
      var value = button.getAttribute('data-copy-value');
      if (!value) {
        return;
      }
      var copy = navigator.clipboard && window.isSecureContext
        ? navigator.clipboard.writeText(value)
        : Promise.reject(new Error('clipboard unavailable'));
      copy.then(function () {
        var original = button.getAttribute('data-copy-label');
        var copied = button.getAttribute('data-copied-label');
        button.title = copied;
        window.setTimeout(function () {
          button.title = original;
        }, 1500);
      }).catch(function () {
        button.title = value;
      });
    });
  });
})();

// Добавление и приглашение пользователя: переключение цели «организация/команда».
(function () {
  document.querySelectorAll('form[data-member-form]').forEach(function (form) {
    var target = form.querySelector('[data-member-target]');
    if (!target) {
      return;
    }
    var teamField = form.querySelector('[data-team-field]');
    var teamSelect = form.querySelector('[data-member-team]');
    var orgField = form.querySelector('[data-org-field]');
    var orgSelect = form.querySelector('[data-member-org]');
    var orgRole = form.querySelector('[data-org-role]');
    var orgRoleSelect = form.querySelector('[data-org-role-select]');
    var teamRole = form.querySelector('[data-team-role]');
    var teamRoleSelect = form.querySelector('[data-team-role-select]');

    function selectTeamOrg() {
      if (!orgSelect || !teamSelect) {
        return;
      }
      var option = teamSelect.options[teamSelect.selectedIndex];
      if (option) {
        var orgID = option.getAttribute('data-org-id');
        if (orgID) {
          orgSelect.value = orgID;
        }
      }
    }

    function syncMemberTarget() {
      var team = target.value === 'team';
      if (orgField) {
        orgField.hidden = team;
      }
      if (teamField) {
        teamField.hidden = !team;
      }
      if (teamSelect) {
        teamSelect.disabled = !team;
        Array.prototype.forEach.call(teamSelect.options, function (option) {
          option.hidden = false;
          option.disabled = false;
        });
      }
      if (orgRole) {
        orgRole.hidden = team;
      }
      if (orgRoleSelect) {
        orgRoleSelect.disabled = team;
      }
      if (teamRole) {
        teamRole.hidden = !team;
      }
      if (teamRoleSelect) {
        teamRoleSelect.disabled = !team;
      }
      if (team) {
        selectTeamOrg();
      }
    }

    if (teamSelect) {
      teamSelect.addEventListener('change', selectTeamOrg);
    }
    target.addEventListener('change', syncMemberTarget);
    syncMemberTarget();
  });
})();

// Грант локальной группы: переключение области «организация/команда».
(function () {
  document.querySelectorAll('form[data-group-grant]').forEach(function (form) {
    var scope = form.querySelector('[data-group-scope]');
    if (!scope) {
      return;
    }
    var teamField = form.querySelector('[data-group-team-field]');
    var teamSelect = form.querySelector('[data-group-team-select]');
    var orgRole = form.querySelector('[data-group-org-role]');
    var orgRoleSelect = form.querySelector('[data-group-org-role-select]');
    var teamRole = form.querySelector('[data-group-team-role]');
    var teamRoleSelect = form.querySelector('[data-group-team-role-select]');

    function syncGroupScope() {
      var team = scope.value === 'team';
      if (orgRole) {
        orgRole.hidden = team;
      }
      if (orgRoleSelect) {
        orgRoleSelect.disabled = team;
      }
      if (teamField) {
        teamField.hidden = !team;
      }
      if (teamSelect) {
        teamSelect.disabled = !team;
      }
      if (teamRole) {
        teamRole.hidden = !team;
      }
      if (teamRoleSelect) {
        teamRoleSelect.disabled = !team;
      }
    }

    scope.addEventListener('change', syncGroupScope);
    syncGroupScope();
  });
})();

