(function () {
  var dict = {
    en: {
      nav_dashboard: 'Overview',
      nav_clients: 'Subscribers',
      nav_policy: 'Smart Policies',
      nav_stream: 'Live Queries',
      nav_api: 'Developer API',
      nav_settings: 'Settings & SSL',
      nav_connect: 'Connect Guide',
      btn_lang: '🌐 فارسی / EN',
      btn_theme: '🌗 Theme',
      btn_logout: 'Sign Out',
      weak_pwd: 'Your admin password does not meet strength requirements. Please update it in Settings & SSL.',
      title_overview: 'Live Engine Telemetry',
      btn_diag: 'Run Diagnostics',
      btn_bench: 'Benchmark Upstreams',
      btn_flush: 'Flush Cache',
      lbl_qps: 'DNS QPS',
      lbl_hit: 'Cache Hit Rate',
      lbl_relays: 'Active SNI Relays',
      lbl_lat: 'Latency (P50 / P95)',
      title_qps_chart: 'Rolling DNS Traffic (60s)',
      title_upstreams: 'Multi-Protocol Upstreams',
      title_bw_usage: 'Upload & Download Usage',
      title_bw_users: 'Usage by Subscriber',
      lbl_bw_down: 'Download (↓)',
      lbl_bw_up: 'Upload (↑)',
      lbl_bw_total: 'Total Usage',
      btn_all_users: 'Show All Users',
      btn_add_upstream: 'Add Upstream',
      title_clients: 'Subscriber Management',
      lbl_allow_all: 'Allow All (Disable Whitelist)',
      btn_add_client: '+ Add Subscriber',
      title_policies: 'Smart Policy Presets & Custom Rules',
      title_policy_tester: 'Live Smart Policy & Domain Tester',
      btn_test_domain: 'Test Domain',
      btn_save_rules: 'Save Custom Lists',
      title_stream: 'Real-Time DNS Query Stream',
      title_api: 'Developer REST API (v2)',
      title_settings: 'Settings, Security, Backup & Updates',
      title_connect: 'Operator Connection Guide'
    },
    fa: {
      nav_dashboard: 'نمای کلی',
      nav_clients: 'مشترکین',
      nav_policy: 'سیاست‌های هوشمند',
      nav_stream: 'جریان زنده کوئری‌ها',
      nav_api: 'وب‌سرویس API',
      nav_settings: 'تنظیمات و SSL',
      nav_connect: 'راهنمای اتصال',
      btn_lang: '🌐 English / فارسی',
      btn_theme: '🌗 تم',
      btn_logout: 'خروج',
      weak_pwd: 'رمز عبور مدیر ضعیف است. لطفاً در بخش تنظیمات آن را تغییر دهید.',
      title_overview: 'تله‌متری زنده موتور',
      btn_diag: 'عیب‌یابی شبکه',
      btn_bench: 'بنچمارک آپ‌استریم‌ها',
      btn_flush: 'پاکسازی کش DNS',
      lbl_qps: 'کوئری بر ثانیه (QPS)',
      lbl_hit: 'نرخ کش (Cache Hit)',
      lbl_relays: 'اتصالات فعال SNI',
      lbl_lat: 'تاخیر (P50 / P95)',
      title_qps_chart: 'نمودار زنده ترافیک ۶۰ ثانیه',
      title_upstreams: 'سرورهای بالادستی (UDP / DoT / DoH)',
      title_bw_usage: 'مصرف آپلود و دانلود DNS',
      title_bw_users: 'مصرف به تفکیک کاربر',
      lbl_bw_down: 'دانلود (↓)',
      lbl_bw_up: 'آپلود (↑)',
      lbl_bw_total: 'مصرف کل',
      btn_all_users: 'نمایش همه کاربران',
      btn_add_upstream: 'افزودن آپ‌استریم',
      title_clients: 'مدیریت مشترکین',
      lbl_allow_all: 'آزادسازی همگانی (غیرفعال‌سازی وایت‌لیست)',
      btn_add_client: '+ افزودن مشترک',
      title_policies: 'سیاست‌های بازی و قوانین سفارشی',
      title_policy_tester: 'تست زنده سیاست هوشمند و دامنه',
      btn_test_domain: 'تست دامنه',
      btn_save_rules: 'ذخیره لیست‌های سفارشی',
      title_stream: 'لاگ زنده کوئری‌های DNS',
      title_api: 'مستندات و کلید API نسخه ۲',
      title_settings: 'تنظیمات، امنیت، بکاپ و آپدیت',
      title_connect: 'راهنمای اتصال اپراتور'
    }
  };

  window.PGDNS_I18N = {
    lang: localStorage.getItem('pgdns_lang') === 'fa' ? 'fa' : 'en',
    t: function (key) {
      var l = this.lang;
      return (dict[l] && dict[l][key]) || (dict.en && dict.en[key]) || key;
    },
    apply: function () {
      var l = this.lang;
      document.documentElement.lang = l;
      document.documentElement.dir = (l === 'fa' ? 'rtl' : 'ltr');
      document.querySelectorAll('[data-i18n]').forEach(function (el) {
        var k = el.getAttribute('data-i18n');
        var v = window.PGDNS_I18N.t(k);
        if (v) el.textContent = v;
      });
    },
    toggle: function () {
      this.lang = (this.lang === 'en' ? 'fa' : 'en');
      localStorage.setItem('pgdns_lang', this.lang);
      this.apply();
    }
  };
})();
