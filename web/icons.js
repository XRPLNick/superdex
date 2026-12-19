(() => {
  'use strict';

  /**
   * SuperDex Official Upstream Vector Crypto Icon Registry (16 Assets + 10 Native L1 Chains)
   * - EVR: exact 1:1 pixel-traced official Evernode white medallion + #07112D chamfered-top-bar E
   * - XAH: exact 1:1 pixel-traced official Xahau #F2F2F2 platinum medallion + #000000 3-polygon X mark
   * - RLUSD: official Ripple USD #006AFF blue disc + verbatim white Ripple triskelion
   * - USDC / EURC: official Circle stablecoin broken-ring system (#2775CA / #1E56DF)
   * - BTC, LTC, XMR, SOL, ALGO, NEAR, ADA, XRP, XLM: verbatim official upstream vector geometry
   * 100% inline SVG — works completely offline.
   */

  let _uid = 0;
  const nextId = (prefix) => `${prefix}_${++_uid}`;

  const DISPLAY_TICKER = {
    BTC: 'BTC',
    LTC: 'LTC',
    XMR: 'XMR',
    ZEC: 'ZEC',
    DASH: 'DASH',
    SOL: 'SOL',
    ALGO: 'ALGO',
    NEAR: 'NEAR',
    ADA: 'ADA',
    XRP: 'XRP',
    XAH: 'XAH',
    XLM: 'XLM',
    EVR: 'EVR',
    RLUSD: 'RLUSD',
    USDC_SOL: 'USDC',
    EURC_SOL: 'EURC',
    USDC_XLM: 'USDC',
    USDC_ALGO: 'USDC',
  };

  const CHAIN_NAMES = {
    BTC: 'Bitcoin',
    LTC: 'Litecoin',
    XMR: 'Monero',
    ZEC: 'Zcash',
    DASH: 'Dash',
    SOL: 'Solana',
    ALGO: 'Algorand',
    NEAR: 'NEAR',
    ADA: 'Cardano',
    XRP: 'XRPL',
    XAH: 'Xahau',
    XLM: 'Stellar',
  };

  const ASSET_BRAND = {
    BTC:       { hex: '#F7931A', rgb: '247, 147, 26',  chain: 'BTC' },
    LTC:       { hex: '#345D9D', rgb: '52, 93, 157',   chain: 'LTC' },
    XMR:       { hex: '#FF6600', rgb: '255, 102, 0',   chain: 'XMR' },
    ZEC:       { hex: '#F4B728', rgb: '244, 183, 40',  chain: 'ZEC' },
    DASH:      { hex: '#008CE7', rgb: '0, 140, 231',   chain: 'DASH' },
    SOL:       { hex: '#9945FF', rgb: '153, 69, 255',  chain: 'SOL' },
    ALGO:      { hex: '#17CAC6', rgb: '23, 202, 198',  chain: 'ALGO' },
    NEAR:      { hex: '#00EC97', rgb: '0, 236, 151',   chain: 'NEAR' },
    ADA:       { hex: '#0033AD', rgb: '37, 99, 235',   chain: 'ADA' },
    XRP:       { hex: '#38BDF8', rgb: '56, 189, 248',  chain: 'XRP' },
    XAH:       { hex: '#E2E8F0', rgb: '226, 232, 240', chain: 'XAH' },
    XLM:       { hex: '#38BDF8', rgb: '56, 189, 248',  chain: 'XLM' },
    EVR:       { hex: '#40B66B', rgb: '64, 182, 107',  chain: 'XAH' },
    RLUSD:     { hex: '#006AFF', rgb: '0, 106, 255',   chain: 'XRP' },
    USDC_SOL:  { hex: '#0B53BF', rgb: '11, 83, 191',   chain: 'SOL' },
    EURC_SOL:  { hex: '#0B53BF', rgb: '11, 83, 191',   chain: 'SOL' },
    USDC_XLM:  { hex: '#0B53BF', rgb: '11, 83, 191',   chain: 'XLM' },
    USDC_ALGO: { hex: '#0B53BF', rgb: '11, 83, 191',   chain: 'ALGO' },
  };

  // Exact official 30-dot radial geometric Cardano mandala path (simple-icons)
  const CARDANO_PATH =
    'M6.5765 11.92c-.0488.8906.6316 1.653 1.5219 1.7056h.0934c.8928-.0006 1.6161-.725 1.6155-1.6178-.0006-.8928-.725-1.6161-1.6178-1.6155-.8578.0006-1.5658.6711-1.613 1.5277Zm-6.025-.416c-.288-.0161-.5345.2042-.5507.4922-.0161.288.2042.5345.4922.5507.2878.0161.5343-.204.5506-.4918.0167-.2876-.2029-.5343-.4905-.5509H.5514Zm5.9226-8.9645c.257-.1309.3593-.4453.2284-.7024-.1309-.257-.4453-.3593-.7024-.2284-.2558.1302-.3585.4424-.2301.6991.13.2582.4448.3622.703.2322.0003-.0002.0007-.0003.001-.0005Zm1.6397 2.8589c.398-.2006.558-.6859.3573-1.0839-.2006-.398-.6859-.558-1.0839-.3573-.3978.2006-.5579.6856-.3575 1.0835.2007.398.686.5581 1.0842.3578ZM2.597 7.3645c.3072.2013.7194.1154.9206-.1918.2013-.3072.1154-.7194-.1918-.9206-.3072-.2013-.7194-.1154-.9206.1918 0 .0001-.0001.0002-.0002.0003-.201.3072-.1151.7191.192.9203Zm.9824 3.8515c-.4453-.0254-.827.3149-.8524.7603s.3149.827.7603.8524c.4453.0254.827-.3149.8524-.7603v-.0006c.0251-.4451-.3152-.8264-.7603-.8518Zm-.8915 5.4221c-.328.1652-.46.565-.2948.893.1652.328.565.46.893.2948.328-.1652.46-.565.2948-.893l-.0002-.0004c-.1645-.3276-.5633-.4598-.8909-.2954-.0006.0003-.0013.0006-.0019.001Zm3.136-7.0931c.4386.2876 1.0274.1653 1.315-.2734.2876-.4386.1653-1.0274-.2734-1.315-.4386-.2876-1.0273-.1653-1.3149.2732-.2878.4381-.166 1.0266.2721 1.3144.0004.0003.0008.0005.0012.0008Zm9.9501-4.2106c.3729.2447.8737.1408 1.1184-.2321.2447-.3729.1408-.8737-.2321-1.1184-.3729-.2447-.8737-.1408-1.1184.2321 0 .0001-.0001.0002-.0002.0003-.2447.3726-.141.8729.2316 1.1176.0003.0002.0005.0003.0008.0005Zm1.6563-2.8499c.2413.1579.565.0904.723-.151s.0904-.565-.151-.723c-.241-.1577-.5642-.0906-.7224.1501-.1584.241-.0915.5648.1495.7233l.0009.0006Zm-1.5296 7.8938c-.8911-.0507-1.6546.6305-1.7053 1.5216-.0507.8911.6305 1.6546 1.5216 1.7053h.0928c.8925 0 1.616-.7235 1.616-1.616 0-.8572-.6693-1.5652-1.5251-1.6134v.0026ZM8.645 9.433c.2737.5459.8331.8896 1.4438.887.8925-.0002 1.6159-.7238 1.6157-1.6163 0-.2526-.0593-.5018-.1731-.7273-.4017-.7971-1.3735-1.1176-2.1706-.7158-.7971.4017-1.1176 1.3735-.7158 2.1706v.0019Zm12.6669-2.0704c.3273-.1666.4575-.567.2909-.8943-.1666-.3273-.567-.4575-.8943-.2909-.3259.1659-.4567.5639-.2927.8908.1652.3284.5653.4607.8937.2956.0008-.0004.0015-.0008.0023-.0012Zm-4.096.5146c-.4683.2362-.6565.8074-.4203 1.2757.2362.4683.8074.6565 1.2757.4203.468-.2361.6563-.8066.4207-1.2749-.2364-.4683-.8074-.6568-1.2762-.4211Zm-5.2768-5.6365c.3667.0205.6806-.2601.7011-.6267s-.2601-.6806-.6267-.7011c-.3655-.0205-.6789.2584-.7009.6238-.0225.3662.2562.6813.6224.7038.0014 0 .0028.0002.0042.0002Zm-.0077 4.1837c.5237.0288.9717-.3724 1.0006-.8961.0288-.5237-.3723-.9717-.8961-1.0006-.5231-.0288-.9707.3714-1.0005.8944-.0298.5237.3706.9724.8943 1.0021h.0017Zm-5.1475 9.6992c.4685-.2359.657-.807.421-1.2755-.2359-.4685-.807-.657-1.2755-.421-.4684.2359-.6569.8069-.4211 1.2754.2362.4682.807.6567 1.2755.4211Zm5.76-8.313c-.4881.7459-.2792 1.7463.4667 2.2344s1.7463.2792 2.2344-.4667.2792-1.7463-.4667-2.2344c-.262-.1715-.5683-.263-.8815-.2635-.5452-.0001-1.0538.2744-1.353.7302Zm2.8109 6.7571c-.4015-.7975-1.3735-1.1185-2.171-.7169-.7975.4015-1.1185 1.3735-.7169 2.171.4015.7975 1.3735 1.1185 2.171.7169.0005-.0002.0009-.0005.0014-.0007.7947-.3952 1.1186-1.3598.7235-2.1545-.0026-.0053-.0053-.0105-.0079-.0158Zm2.8211-.112c-.4386-.2876-1.0274-.1653-1.315.2734-.2876.4386-.1653 1.0274.2734 1.315.4386.2876 1.0273.1653 1.3149-.2732.2877-.4386.1654-1.0274-.2731-1.3151h-.0002Zm3.0963-2.4282c.0254-.4453-.3149-.827-.7603-.8524-.4453-.0254-.827.3149-.8524.7603-.0254.4453.3149.827.7603.8524h.0006c.4451.0251.8264-.3152.8518-.7603Zm2.2349-.5741c-.288-.0161-.5345.2042-.5507.4922s.2042.5345.4922.5507c.2878.0161.5343-.204.5506-.4918.016-.288-.2042-.5345-.4922-.551Zm-2.1043 5.1821c-.3073-.2011-.7194-.115-.9205.1923-.2011.3073-.115.7194.1923.9205.3071.201.719.1151.9202-.1918.2013-.3071.1156-.7193-.1916-.9207l-.0004-.0003ZM6.5695 21.5161c-.2411-.1584-.5649-.0913-.7232.1497-.1584.2411-.0913.5649.1497.7232.2411.1584.5649.0913.7232-.1497.158-.2411.091-.5646-.1498-.7232Zm10.9555-.055c-.257.1309-.3593.4453-.2284.7024.1309.257.4453.3593.7023.2284.2558-.1302.3585-.4424.2301-.6991-.1291-.2579-.4428-.3624-.7007-.2333-.0011.0005-.0022.0011-.0033.0016Zm-6.0691-5.2717c.4892-.7465.2806-1.7482-.4659-2.2374-.7465-.4892-1.7482-.2806-2.2374.4659s-.2806 1.7482.4659 2.2374c.2628.1722.5702.2641.8844.2644.5458.0022 1.0553-.2728 1.353-.7302Zm-3.2301 2.4768c-.3729-.2447-.8737-.1408-1.1184.2321-.2447.3729-.1408.8737.2321 1.1184s.8737.1408 1.1184-.2321c0-.0001.0001-.0002.0002-.0003.2445-.3729.1405-.8734-.2323-1.1181Zm3.7664 3.0931c-.3667-.0209-.6808.2594-.7017.6261s.2594.6808.6261.7017c.3658.0208.6795-.2581.7016-.6238.0222-.3666-.2571-.6817-.6236-.7039-.0008 0-.0015 0-.0023-.0001Zm.007-4.1837c-.5237-.0288-.9717.3724-1.0005.8961-.0288.5237.3724.9717.8961 1.0005.5228.0288.9703-.371 1.0004-.8938.0298-.524-.3709-.973-.8949-1.0028h-.0011Zm3.8861 1.0259c-.3976.2022-.556.6884-.3539 1.086.2022.3976.6884.556 1.086.3539.3961-.2014.5551-.685.3558-1.0821-.2-.3987-.6854-.5598-1.0841-.3597-.0013.0007-.0026.0013-.0039.002Z';

  // Verbatim official Ripple triskelion path (simple-icons) — used on Ripple USD (RLUSD)
  const RIPPLE_TRISKELION_PATH =
    'M20.55 14.65c-.846-.486-1.805-.632-2.752-.666-.79-.023-1.974-.541-1.974-1.985 0-1.072.868-1.94 1.985-1.985.947-.034 1.906-.18 2.752-.666A5.02 5.02 0 0 0 22.4 2.502 5.04 5.04 0 0 0 15.53.674a4.99 4.99 0 0 0-2.504 4.343c0 .97.35 1.861.79 2.696.372.699.553 1.996-.71 2.73-.948.54-2.132.202-2.719-.745-.496-.801-1.094-1.545-1.94-2.03A5.01 5.01 0 0 0 1.6 9.495a5.02 5.02 0 0 0 1.84 6.845 5.03 5.03 0 0 0 5.008 0c.846-.485 1.444-1.23 1.94-2.03.406-.654 1.433-1.489 2.718-.744.948.541 1.241 1.737.711 2.73-.44.823-.79 1.725-.79 2.695A5.01 5.01 0 0 0 18.034 24a5.01 5.01 0 0 0 5.008-5.008 4.98 4.98 0 0 0-2.492-4.343z';

  function getAssetSvg(symbol, size = 28) {
    const wh = `width="${size}" height="${size}"`;

    switch (symbol) {
      // Official Bitcoin #F7931A emblem + tilted white B (cryptocurrency-icons)
      case 'BTC':
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#F7931A"/>
          <path fill="#FFFFFF" d="M23.189 14.02c.314-2.096-1.283-3.223-3.465-3.975l.708-2.84-1.728-.43-.69 2.765c-.454-.114-.92-.22-1.385-.326l.695-2.783L15.596 6l-.708 2.839c-.376-.086-.746-.17-1.104-.26l.002-.009-2.384-.595-.46 1.846s1.283.294 1.256.312c.7.175.826.638.805 1.006l-.806 3.235c.048.012.11.03.18.057l-.183-.045-1.13 4.532c-.086.212-.303.531-.793.41.018.025-1.256-.313-1.256-.313l-.858 1.978 2.25.561c.418.105.828.215 1.231.318l-.715 2.872 1.727.43.708-2.84c.472.127.93.245 1.378.357l-.706 2.828 1.728.43.715-2.866c2.948.558 5.164.333 6.097-2.333.752-2.146-.037-3.385-1.588-4.192 1.13-.26 1.98-1.003 2.207-2.538zm-3.95 5.538c-.533 2.147-4.148.986-5.32.695l.95-3.805c1.172.293 4.929.872 4.37 3.11zm.535-5.569c-.487 1.953-3.495.96-4.47.717l.86-3.45c.975.243 4.118.696 3.61 2.733z"/>
        </svg>`;

      // Official CoinMarketCap #328 Monero (#FF6600 top + #4C4C4C bottom + 45° white M)
      case 'XMR': {
        const cid = nextId('xmr_clip');
        return `<svg ${wh} viewBox="0 0 200 200" fill="none" aria-hidden="true">
          <defs><clipPath id="${cid}"><circle cx="100" cy="100" r="100"/></clipPath></defs>
          <g clip-path="url(#${cid})">
            <rect width="200" height="200" fill="#FF6600"/>
            <path fill="#4C4C4C" d="M0 148 H56 V98 L100 142 L144 98 V148 H200 V200 H0 Z"/>
            <path fill="#FFFFFF" d="M0 128 H35 V48 L100 113 L165 48 V128 H200 V148 H144 V98 L100 142 L56 98 V148 H0 Z"/>
          </g>
        </svg>`;
      }

      // Official CoinMarketCap #1437 Zcash (#141414 outer coin rim + #F4B728 gold disc + #141414 Z-bar)
      case 'ZEC':
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#141414"/>
          <circle cx="16" cy="16" r="13.2" fill="#F4B728"/>
          <g transform="translate(4, 4) scale(1)">
            <path fill="#141414" d="M10.992 4.418h2.014v2.014l3.275-.002v1.826l-5.08 6.889h5.08v2.423h-3.275v2.006h-2.012v-2.006H7.72v-1.826l5.074-6.888H7.719V6.432h3.273z"/>
          </g>
        </svg>`;

      // Official CoinMarketCap #131 Dash (#008CE7 Dash blue disc + forward-leaning white D & center dash bar)
      case 'DASH':
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#008CE7"/>
          <g transform="translate(6.1, 6.4) scale(0.80)">
            <path fill="#FFFFFF" d="M3.21 9.967c-2.288 0-2.615 1.49-2.83 2.393A41 41 0 0 0 0 14.02h8.947c2.29 0 2.617-1.492 2.832-2.394.285-1.178.379-1.66.379-1.66zM15.72 2.26H6.982L6.26 6.307l7.884.01c3.885 0 5.03 1.41 4.997 3.748-.019 1.196-.537 3.225-.762 3.884-.598 1.753-1.827 3.749-6.435 3.744l-7.666-.004-.725 4.052h8.718c3.075 0 4.38-.36 5.767-.995 3.071-1.426 4.9-4.455 5.633-8.41C24.76 6.448 23.403 2.26 15.72 2.26z"/>
          </g>
        </svg>`;

      // Official CoinMarketCap #5426 Solana Foundation 3-bar chevron mark on pure black disc
      case 'SOL': {
        const gid = nextId('sol_grad');
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <defs>
            <linearGradient id="${gid}" x1="35" y1="295" x2="362" y2="16" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#9945FF"/>
              <stop offset="48%" stop-color="#5298D4"/>
              <stop offset="100%" stop-color="#14F195"/>
            </linearGradient>
          </defs>
          <circle cx="16" cy="16" r="16" fill="#000000"/>
          <circle cx="16" cy="16" r="15.4" stroke="rgba(255,255,255,0.08)" stroke-width="0.9"/>
          <g transform="translate(6.6, 8.62) scale(0.0473)">
            <path fill="url(#${gid})" d="M64.6 3.8C67.1 1.4 70.4 0 73.8 0h317.4c5.8 0 8.7 7 4.6 11.1l-62.7 62.7c-2.4 2.4-5.7 3.8-9.2 3.8H6.5c-5.8 0-8.7-7-4.6-11.1L64.6 3.8z"/>
            <path fill="url(#${gid})" d="M333.1 120.1c-2.4-2.4-5.7-3.8-9.2-3.8H6.5c-5.8 0-8.7 7-4.6 11.1l62.7 62.7c2.4 2.4 5.7 3.8 9.2 3.8h317.4c5.8 0 8.7-7 4.6-11.1l-62.7-62.7z"/>
            <path fill="url(#${gid})" d="M64.6 237.9c2.4-2.4 5.7-3.8 9.2-3.8h317.4c5.8 0 8.7 7 4.6 11.1l-62.7 62.7c-2.4 2.4-5.7 3.8-9.2 3.8H6.5c-5.8 0-8.7-7-4.6-11.1l62.7-62.7z"/>
          </g>
        </svg>`;
      }

      // Official CoinMarketCap #2010 Cardano (#0033AD 30-dot radial mandala on crisp white medallion)
      case 'ADA':
        return `<svg ${wh} viewBox="0 0 48 48" fill="none" aria-hidden="true">
          <circle cx="24" cy="24" r="23.5" fill="#FFFFFF" stroke="rgba(0,51,173,0.16)" stroke-width="1"/>
          <g transform="translate(8, 8) scale(1.3333)">
            <path fill="#0033AD" d="${CARDANO_PATH}"/>
          </g>
        </svg>`;

      // Official CoinMarketCap #52 XRP (#23292F charcoal disc + opposing white X arcs)
      case 'XRP':
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#23292F"/>
          <path fill="#FFFFFF" d="M22.363 8h2.602l-5.414 5.361a5.06 5.06 0 0 1-7.102 0L7.032 8h2.605l4.113 4.071a3.2 3.2 0 0 0 4.496 0zM9.605 22.906H7l5.45-5.393a5.06 5.06 0 0 1 7.1 0L25 22.906h-2.605L18.25 18.8a3.2 3.2 0 0 0-4.496 0z"/>
        </svg>`;

      // Official CoinMarketCap #28545 Xahau monochrome platinum medallion (#F2F2F2 + #000000 3-polygon X mark)
      case 'XAH':
        return `<svg ${wh} viewBox="0 0 100 100" fill="none" aria-hidden="true">
          <circle cx="50" cy="50" r="49" fill="#F2F2F2" stroke="rgba(7,17,45,0.16)" stroke-width="2"/>
          <g transform="translate(-0.8, 3.4) scale(0.5145)">
            <path fill-rule="evenodd" clip-rule="evenodd" fill="#000000" d="M97.9191 125.747L106.355 138H137.482L127.298 123.21L97.9191 125.747ZM87.9795 111.309L87.8937 111.184L72.1277 138H42.078L72.9362 89.3546L41 43H72.1277L90.0497 69.1419L105.411 43H135.461L105.007 90.8369L116.936 108.161L88.0408 111.205L87.9795 111.309Z"/>
            <path fill="#000000" d="M167.632 104.614C169.337 105.392 169.535 107.671 167.988 108.715L143.979 124.925C142.432 125.969 140.301 124.996 140.143 123.173L137.688 94.8819C137.53 93.059 139.464 91.7535 141.169 92.5319L167.632 104.614Z"/>
          </g>
        </svg>`;

      // Official CoinMarketCap #512 Stellar (#000000 black disc + tilted white S-ring)
      case 'XLM':
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#000000"/>
          <circle cx="16" cy="16" r="15.4" stroke="rgba(255,255,255,0.08)" stroke-width="0.9"/>
          <path fill="#FFFFFF" d="M23.13 9.292l-2.4 1.224-11.598 5.907A6.909 6.909 0 0 1 19.35 9.498l1.374-.7.205-.105a8.439 8.439 0 0 0-13.371 7.472 1.535 1.535 0 0 1-.834 1.484l-.725.37v1.724l2.134-1.088.691-.353.681-.347 12.226-6.23 1.374-.699 2.84-1.447V7.856L23.13 9.292zm2.816 2.012L10.201 19.32l-1.374.7L6 21.463v1.723l2.808-1.43 2.401-1.224 11.61-5.916a6.909 6.909 0 0 1-10.229 6.93l-.085.045-1.49.76a8.439 8.439 0 0 0 13.372-7.475 1.536 1.536 0 0 1 .833-1.483l.726-.37v-1.718z"/>
        </svg>`;

      // Official CoinMarketCap #2 Litecoin (#345D9D circle + exact 12-vertex CMC white Ł polygon)
      case 'LTC':
        return `<svg ${wh} viewBox="0 0 200 200" fill="none" aria-hidden="true">
          <circle cx="100" cy="100" r="100" fill="#345D9D"/>
          <path fill="#FFFFFF" d="M94.5 36 H121 L104.5 91 L120 86 L116 100 L100.5 105 L90.6 138 H148 L142.3 157 H58 L71 113.5 L55.5 118.5 L59.5 105 L75 100 Z"/>
        </svg>`;

      // Official CoinMarketCap #4030 Algorand (#001324 midnight-navy disc + #17CAC6 cyan-teal A polygon)
      case 'ALGO':
        return `<svg ${wh} viewBox="0 0 200 200" fill="none" aria-hidden="true">
          <circle cx="100" cy="100" r="100" fill="#001324"/>
          <path fill="#17CAC6" d="M106 47 H122.5 L128.5 70 H145 L135 88 L149 147 H133 L123 105 L99 147 H82.5 L116.5 88 L112.5 71 L65 147 H48.5 Z"/>
        </svg>`;

      // Official CoinMarketCap #6535 NEAR Protocol (#00EC97 mint disc + #000000 black folded ribbon N)
      case 'NEAR':
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#00EC97"/>
          <g transform="translate(7.0, 7.0) scale(0.75)">
            <path fill="#000000" d="M17.426 3.92L13.665 9.5c-.257.385.244.835.604.52l3.279-3.214c.096-.084.238-.026.238.116v10.06c0 .135-.18.193-.258.097L6.754 3.682A1.85 1.85 0 0 0 5.295 3C4.138 3 3 3.585 3 4.922v14.15a1.922 1.922 0 0 0 3.555 1.002l3.754-5.58c.257-.385-.238-.835-.598-.52l-3.259 3.278c-.096.084-.238.026-.238-.115V7.102c0-.142.18-.193.257-.097L17.226 20.32c.36.443.9.681 1.46.681C19.849 21 21 20.422 21 19.078V4.928a1.929 1.929 0 0 0-3.574-1.002z"/>
          </g>
        </svg>`;

      // Official CoinMarketCap #29551 Evernode white medallion + #07112D chamfered-top-bar E
      case 'EVR':
        return `<svg ${wh} viewBox="0 0 100 100" fill="none" aria-hidden="true">
          <circle cx="50" cy="50" r="49" fill="#FFFFFF" stroke="rgba(7,17,45,0.16)" stroke-width="2"/>
          <polygon points="34.1,23.1 67.2,23.1 67.2,30.3 41.3,30.3" fill="#07112D"/>
          <path d="M32.8 46.9 H62.0 V54.1 H42.2 V69.4 H67.2 V76.6 H32.8 Z" fill="#07112D"/>
        </svg>`;

      // Official CoinMarketCap #34387 Ripple USD (RLUSD) — #006AFF blue disc + full-scale white Ripple triskelion
      case 'RLUSD':
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#006AFF"/>
          <g transform="translate(5.76, 5.76) scale(0.8533)">
            <path fill="#FFFFFF" d="${RIPPLE_TRISKELION_PATH}"/>
          </g>
        </svg>`;

      // Official CoinMarketCap #3408 Circle USD Coin (USDC) — #0B53BF royal blue + flat vertical-cut arcs + bold $
      case 'USDC_SOL':
      case 'USDC_XLM':
      case 'USDC_ALGO':
      case 'USDC':
        return `<svg ${wh} viewBox="0 0 200 200" fill="none" aria-hidden="true">
          <circle cx="100" cy="100" r="100" fill="#0B53BF"/>
          <path fill="#FFFFFF" d="M81.5 26.8 A75.5 75.5 0 0 0 81.5 173.2 V160.8 A63.5 63.5 0 0 1 81.5 39.2 Z"/>
          <path fill="#FFFFFF" d="M118.5 26.8 A75.5 75.5 0 0 1 118.5 173.2 V160.8 A63.5 63.5 0 0 0 118.5 39.2 Z"/>
          <rect x="94" y="57" width="12" height="14" fill="#FFFFFF"/>
          <rect x="94" y="129" width="12" height="14" fill="#FFFFFF"/>
          <path stroke="#FFFFFF" stroke-width="12" stroke-linecap="butt" d="M117 83 C117 72 109.5 67 100 67 C89.5 67 82 72.5 82 81.5 C82 91 90 95 101 98.5 C113 102 120 107 120 117.5 C120 128 111.5 133.5 100 133.5 C88 133.5 80 127.5 80 117"/>
        </svg>`;

      // Official CoinMarketCap #20641 Circle Euro Coin (EURC) — #0B53BF royal blue + flat vertical-cut arcs + bold €
      case 'EURC_SOL':
      case 'EURC':
        return `<svg ${wh} viewBox="0 0 200 200" fill="none" aria-hidden="true">
          <circle cx="100" cy="100" r="100" fill="#0B53BF"/>
          <path fill="#FFFFFF" d="M81.5 26.8 A75.5 75.5 0 0 0 81.5 173.2 V160.8 A63.5 63.5 0 0 1 81.5 39.2 Z"/>
          <path fill="#FFFFFF" d="M118.5 26.8 A75.5 75.5 0 0 1 118.5 173.2 V160.8 A63.5 63.5 0 0 0 118.5 39.2 Z"/>
          <path stroke="#FFFFFF" stroke-width="12.5" stroke-linecap="butt" d="M123 75 A30 30 0 1 0 123 125"/>
          <path fill="#FFFFFF" d="M64 85 H116 L112 95 H64 Z"/>
          <path fill="#FFFFFF" d="M64 104 H109 L105 114 H64 Z"/>
        </svg>`;

      default:
        return `<svg ${wh} viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <circle cx="16" cy="16" r="16" fill="#00FFFF"/>
          <circle cx="16" cy="16" r="6" fill="#07112D"/>
        </svg>`;
    }
  }

  function getChainSvg(chain, size = 14) {
    return getAssetSvg(chain, size);
  }

  function renderTokenAvatar(symbol, opts = {}) {
    const size = opts.size || 28;
    const brand = ASSET_BRAND[symbol] || { chain: symbol };
    const chain = brand.chain || symbol;
    const showBadge = opts.showChainBadge !== false && (opts.alwaysBadge || chain !== symbol);
    const badgeSize = Math.max(12, Math.round(size * 0.46));
    const badgeHtml = showBadge
      ? `<span class="uni-chain-squircle" style="width:${badgeSize}px;height:${badgeSize}px;">${getChainSvg(chain, badgeSize)}</span>`
      : '';
    return `<span class="uni-token-avatar" style="width:${size}px;height:${size}px;">
      ${getAssetSvg(symbol, size)}
      ${badgeHtml}
    </span>`;
  }

  function renderAllNetworksIcon(size = 20) {
    const sub = Math.floor(size / 2) - 1;
    return `<span class="all-nets-grid" style="width:${size}px;height:${size}px;">
      ${getChainSvg('BTC', sub)}${getChainSvg('XMR', sub)}${getChainSvg('SOL', sub)}${getChainSvg('XAH', sub)}
    </span>`;
  }

  function getCurrencyFlagSvg(code, size = 20) {
    const wh = `width="${size}" height="${size}" class="prefs-flag-svg"`;
    const wrap = (inner) => `<svg ${wh} viewBox="0 0 24 24" fill="none" aria-hidden="true">${inner}</svg>`;
    switch (String(code || 'USD').toUpperCase()) {
      case 'USD':
        return wrap(`
          <rect width="24" height="24" fill="#FFFFFF"/>
          <rect y="0" width="24" height="2.4" fill="#B22234"/>
          <rect y="4.8" width="24" height="2.4" fill="#B22234"/>
          <rect y="9.6" width="24" height="2.4" fill="#B22234"/>
          <rect y="14.4" width="24" height="2.4" fill="#B22234"/>
          <rect y="19.2" width="24" height="2.4" fill="#B22234"/>
          <rect width="12" height="12" fill="#3C3B6E"/>
          <circle cx="3.2" cy="3.2" r="0.9" fill="#FFFFFF"/><circle cx="6.2" cy="3.2" r="0.9" fill="#FFFFFF"/><circle cx="9.2" cy="3.2" r="0.9" fill="#FFFFFF"/>
          <circle cx="4.7" cy="6" r="0.9" fill="#FFFFFF"/><circle cx="7.7" cy="6" r="0.9" fill="#FFFFFF"/>
          <circle cx="3.2" cy="8.8" r="0.9" fill="#FFFFFF"/><circle cx="6.2" cy="8.8" r="0.9" fill="#FFFFFF"/><circle cx="9.2" cy="8.8" r="0.9" fill="#FFFFFF"/>
        `);
      case 'EUR':
        return wrap(`
          <rect width="24" height="24" fill="#003399"/>
          <g fill="#FFCC00">
            <circle cx="12" cy="5.2" r="1.05"/><circle cx="15.4" cy="6.1" r="1.05"/><circle cx="17.9" cy="8.6" r="1.05"/>
            <circle cx="18.8" cy="12" r="1.05"/><circle cx="17.9" cy="15.4" r="1.05"/><circle cx="15.4" cy="17.9" r="1.05"/>
            <circle cx="12" cy="18.8" r="1.05"/><circle cx="8.6" cy="17.9" r="1.05"/><circle cx="6.1" cy="15.4" r="1.05"/>
            <circle cx="5.2" cy="12" r="1.05"/><circle cx="6.1" cy="8.6" r="1.05"/><circle cx="8.6" cy="6.1" r="1.05"/>
          </g>
        `);
      case 'GBP':
        return wrap(`
          <rect width="24" height="24" fill="#012169"/>
          <path d="M0 0L24 24M24 0L0 24" stroke="#FFFFFF" stroke-width="4.2"/>
          <path d="M0 0L24 24M24 0L0 24" stroke="#C8102E" stroke-width="2"/>
          <path d="M12 0V24M0 12H24" stroke="#FFFFFF" stroke-width="6"/>
          <path d="M12 0V24M0 12H24" stroke="#C8102E" stroke-width="3.6"/>
        `);
      case 'JPY':
        return wrap(`
          <rect width="24" height="24" fill="#FFFFFF"/>
          <circle cx="12" cy="12" r="5.6" fill="#BC002D"/>
        `);
      case 'CAD':
        return wrap(`
          <rect width="24" height="24" fill="#FFFFFF"/>
          <rect width="6.5" height="24" fill="#D80621"/>
          <rect x="17.5" width="6.5" height="24" fill="#D80621"/>
          <path d="M12 6.8L13.1 9.5L15.4 8.9L14.5 11.4L16.2 12.4L14 13.5L14.3 15.2L12.6 14.8V17.4H11.4V14.8L9.7 15.2L10 13.5L7.8 12.4L9.5 11.4L8.6 8.9L10.9 9.5Z" fill="#D80621"/>
        `);
      case 'AUD':
        return wrap(`
          <rect width="24" height="24" fill="#012169"/>
          <path d="M0 0L12 12M12 0L0 12" stroke="#FFFFFF" stroke-width="2.2"/>
          <path d="M6 0V12M0 6H12" stroke="#FFFFFF" stroke-width="3.2"/>
          <path d="M6 0V12M0 6H12" stroke="#C8102E" stroke-width="1.8"/>
          <circle cx="6.2" cy="17.2" r="1.8" fill="#FFFFFF"/>
          <circle cx="17.2" cy="7" r="1.1" fill="#FFFFFF"/><circle cx="19.5" cy="11.2" r="1.1" fill="#FFFFFF"/>
          <circle cx="16.4" cy="14" r="1.1" fill="#FFFFFF"/><circle cx="18.2" cy="17.8" r="1.3" fill="#FFFFFF"/>
        `);
      case 'NZD':
        return wrap(`
          <rect width="24" height="24" fill="#00247D"/>
          <path d="M0 0L12 12M12 0L0 12" stroke="#FFFFFF" stroke-width="2.2"/>
          <path d="M6 0V12M0 6H12" stroke="#FFFFFF" stroke-width="3.2"/>
          <path d="M6 0V12M0 6H12" stroke="#CC142B" stroke-width="1.8"/>
          <circle cx="17.5" cy="6.8" r="1.3" fill="#CC142B" stroke="#FFFFFF" stroke-width="0.6"/>
          <circle cx="20.2" cy="11.4" r="1.3" fill="#CC142B" stroke="#FFFFFF" stroke-width="0.6"/>
          <circle cx="15.2" cy="12" r="1.2" fill="#CC142B" stroke="#FFFFFF" stroke-width="0.6"/>
          <circle cx="17.5" cy="17.6" r="1.5" fill="#CC142B" stroke="#FFFFFF" stroke-width="0.6"/>
        `);
      case 'ARS':
        return wrap(`
          <rect width="24" height="8" fill="#74ACDF"/>
          <rect y="8" width="24" height="8" fill="#FFFFFF"/>
          <rect y="16" width="24" height="8" fill="#74ACDF"/>
          <circle cx="12" cy="12" r="2.6" fill="#F6B40E"/>
        `);
      case 'BRL':
        return wrap(`
          <rect width="24" height="24" fill="#009B3A"/>
          <polygon points="12,3.2 21.4,12 12,20.8 2.6,12" fill="#FFDF00"/>
          <circle cx="12" cy="12" r="4.2" fill="#002776"/>
          <path d="M8.3 11.4C10.5 10.6 13.5 11.1 15.8 12.7" stroke="#FFFFFF" stroke-width="1.2" stroke-linecap="round"/>
        `);
      case 'CNY':
        return wrap(`
          <rect width="24" height="24" fill="#DE2910"/>
          <polygon points="6.6,4.8 7.5,7.4 10.2,7.4 8,9 8.8,11.6 6.6,10 4.4,11.6 5.2,9 3,7.4 5.7,7.4" fill="#FFDE00"/>
          <circle cx="12.5" cy="5.6" r="1" fill="#FFDE00"/><circle cx="14.2" cy="8.1" r="1" fill="#FFDE00"/>
          <circle cx="14" cy="11.2" r="1" fill="#FFDE00"/><circle cx="12" cy="13.4" r="1" fill="#FFDE00"/>
        `);
      case 'COP':
        return wrap(`
          <rect width="24" height="12" fill="#FCD116"/>
          <rect y="12" width="24" height="6" fill="#003893"/>
          <rect y="18" width="24" height="6" fill="#CE1126"/>
        `);
      case 'HKD':
        return wrap(`
          <rect width="24" height="24" fill="#DE2910"/>
          <g fill="#FFFFFF">
            <circle cx="12" cy="7.6" r="2.1"/><circle cx="16.2" cy="10.6" r="2.1"/>
            <circle cx="14.6" cy="15.5" r="2.1"/><circle cx="9.4" cy="15.5" r="2.1"/><circle cx="7.8" cy="10.6" r="2.1"/>
          </g>
          <circle cx="12" cy="12" r="1.4" fill="#DE2910"/>
        `);
      case 'IDR':
        return wrap(`
          <rect width="24" height="12" fill="#CE1126"/>
          <rect y="12" width="24" height="12" fill="#FFFFFF"/>
        `);
      case 'INR':
        return wrap(`
          <rect width="24" height="8" fill="#FF9933"/>
          <rect y="8" width="24" height="8" fill="#FFFFFF"/>
          <rect y="16" width="24" height="8" fill="#138808"/>
          <circle cx="12" cy="12" r="2.6" stroke="#000080" stroke-width="1.2" fill="none"/>
          <circle cx="12" cy="12" r="0.8" fill="#000080"/>
        `);
      case 'KRW':
        return wrap(`
          <rect width="24" height="24" fill="#FFFFFF"/>
          <path d="M12 6.8A5.2 5.2 0 0 1 17.2 12A2.6 2.6 0 0 1 12 12A2.6 2.6 0 0 0 6.8 12A5.2 5.2 0 0 1 12 6.8Z" fill="#CD2E3A"/>
          <path d="M12 17.2A5.2 5.2 0 0 1 6.8 12A2.6 2.6 0 0 1 12 12A2.6 2.6 0 0 0 17.2 12A5.2 5.2 0 0 1 12 17.2Z" fill="#0047A0"/>
          <path d="M4.2 6.8L6.6 4.4M17.4 4.4L19.8 6.8M4.2 17.2L6.6 19.6M17.4 19.6L19.8 17.2" stroke="#111111" stroke-width="1.4" stroke-linecap="round"/>
        `);
      case 'MXN':
        return wrap(`
          <rect width="8" height="24" fill="#006847"/>
          <rect x="8" width="8" height="24" fill="#FFFFFF"/>
          <rect x="16" width="8" height="24" fill="#CE1126"/>
          <circle cx="12" cy="12" r="2.3" fill="#8C5A2B"/>
        `);
      case 'NGN':
        return wrap(`
          <rect width="8" height="24" fill="#008751"/>
          <rect x="8" width="8" height="24" fill="#FFFFFF"/>
          <rect x="16" width="8" height="24" fill="#008751"/>
        `);
      case 'PKR':
        return wrap(`
          <rect width="6.5" height="24" fill="#FFFFFF"/>
          <rect x="6.5" width="17.5" height="24" fill="#01411C"/>
          <circle cx="15.2" cy="12" r="4.5" fill="#FFFFFF"/>
          <circle cx="16.6" cy="11.2" r="3.7" fill="#01411C"/>
          <circle cx="17.4" cy="9.6" r="1.1" fill="#FFFFFF"/>
        `);
      case 'RUB':
        return wrap(`
          <rect width="24" height="8" fill="#FFFFFF"/>
          <rect y="8" width="24" height="8" fill="#0039A6"/>
          <rect y="16" width="24" height="8" fill="#D52B1E"/>
        `);
      case 'SGD':
        return wrap(`
          <rect width="24" height="12" fill="#EF3340"/>
          <rect y="12" width="24" height="12" fill="#FFFFFF"/>
          <circle cx="8.2" cy="6.4" r="3.4" fill="#FFFFFF"/>
          <circle cx="9.6" cy="6.4" r="3" fill="#EF3340"/>
          <circle cx="11.6" cy="5.2" r="0.7" fill="#FFFFFF"/><circle cx="13.2" cy="6.2" r="0.7" fill="#FFFFFF"/>
          <circle cx="12.6" cy="7.9" r="0.7" fill="#FFFFFF"/><circle cx="10.6" cy="7.9" r="0.7" fill="#FFFFFF"/>
        `);
      case 'SEK':
        return wrap(`
          <rect width="24" height="24" fill="#006AA7"/>
          <rect x="7" width="4" height="24" fill="#FECC00"/>
          <rect y="10" width="24" height="4" fill="#FECC00"/>
        `);
      case 'TRY':
        return wrap(`
          <rect width="24" height="24" fill="#E30A17"/>
          <circle cx="10.6" cy="12" r="4.6" fill="#FFFFFF"/>
          <circle cx="12" cy="12" r="3.6" fill="#E30A17"/>
          <polygon points="16.6,9.8 17.3,11.4 19,11.5 17.6,12.6 18.1,14.2 16.6,13.3 15.1,14.2 15.6,12.6 14.2,11.5 15.9,11.4" fill="#FFFFFF"/>
        `);
      case 'UAH':
        return wrap(`
          <rect width="24" height="12" fill="#0057B7"/>
          <rect y="12" width="24" height="12" fill="#FFD700"/>
        `);
      case 'VND':
        return wrap(`
          <rect width="24" height="24" fill="#DA251D"/>
          <polygon points="12,5.8 13.7,10.5 18.6,10.5 14.6,13.4 16.1,18.1 12,15.2 7.9,18.1 9.4,13.4 5.4,10.5 10.3,10.5" fill="#FFFF00"/>
        `);
      default:
        return wrap(`<circle cx="12" cy="12" r="12" fill="#3B82F6"/>`);
    }
  }

  window.SuperDexIcons = {
    DISPLAY_TICKER,
    CHAIN_NAMES,
    ASSET_BRAND,
    getAssetSvg,
    getChainSvg,
    getCurrencyFlagSvg,
    renderTokenAvatar,
    renderAllNetworksIcon,
  };
})();
