"""Ordinary ways to write an app that the benchmark doesn't cover. Each of these went wrong at first."""

import pytest
from test_source_helpers import look

CONTROLLER_APP = {
    "src/routes.ts": """
import { Router } from 'express';
import { AuthController } from './auth.controller';
import { loginLimiter } from './limits';
const router = Router();
const controller = new AuthController();
router.post('/login', loginLimiter, controller.login);
router.post('/tasks', controller.addTask);
""",
    "src/auth.controller.ts": """
import { AuthService } from './auth.service';
export class AuthController {
  private authService = new AuthService();
  login = async (req, res) => {
    const { email, password } = loginSchema.parse(req.body);
    res.json(await this.authService.login(email, password));
  };
  async addTask(req, res) {
    res.json(await this.authService.save(req.user.id, req.body));
  }
}
""",
    "src/auth.service.ts": """
import bcrypt from 'bcrypt';
export class AuthService {
  async login(email: string, password: string): Promise<string> {
    const user = await db.find(email);
    if (!user) {
      throw new AppError(401, 'Invalid credentials');
    }
    if (!(await bcrypt.compare(password, user.password))) throw new AppError(401, 'Invalid credentials');
    return sign(user);
  }
}
""",
    "src/limits.ts": "import rateLimit from 'express-rate-limit';\nexport const loginLimiter = rateLimit({ max: 10 });\n",
}


def found(tmp_path, files):
    return sorted(f"{f['rule_id']} {f['about']}" for f in look(tmp_path, files)["findings"])


def test_controllers_and_services_written_as_classes(tmp_path):
    assert found(tmp_path, CONTROLLER_APP) == ["SOURCE-002 POST /tasks in src/routes.ts", "SOURCE-008 POST /login in src/routes.ts"]


def test_a_service_that_is_handed_to_the_controller(tmp_path):
    controller = CONTROLLER_APP["src/auth.controller.ts"].replace(
        "private authService = new AuthService();", "constructor(private readonly authService: AuthService) {}"
    )
    files = {**CONTROLLER_APP, "src/auth.controller.ts": controller}
    assert "SOURCE-008 POST /login in src/routes.ts" in found(tmp_path, files)
    files["src/routes.ts"] = files["src/routes.ts"].replace("loginLimiter, ", "")
    assert "SOURCE-005 POST /login in src/routes.ts" in found(tmp_path, files)


HONO = """
import { Hono } from 'hono'
import { jwt } from 'hono/jwt'
const app = new Hono()
app.use('/api/private/*', (c, next) => jwt({ secret: c.env.JWT_SECRET })(c, next))
app.get('/api/private/me', (c) => c.json(c.get('jwtPayload')))
app.post('/api/private/items', async (c) => {
  const body = await c.req.json<{ name: string }>()
  return c.json(await add(body.name))
})
"""


def test_hono_answers_are_not_input(tmp_path):
    assert found(tmp_path, {"src/index.ts": HONO}) == ["SOURCE-002 POST /api/private/items in src/index.ts"]


def test_auth_js_with_an_arrow_function(tmp_path):
    code = """
import { compare } from "bcryptjs";
export const { handlers, auth } = NextAuth({
  providers: [
    Credentials({
      authorize: async (credentials) => {
        const { email, password } = await signInSchema.parseAsync(credentials);
        const user = await db.user.findUnique({ where: { email } });
        if (!user || !user.passwordHash) return null;
        return (await compare(password, user.passwordHash)) ? user : null;
      },
    }),
  ],
});
"""
    assert found(tmp_path, {"lib/auth.ts": code}) == ["SOURCE-005 authorize() in lib/auth.ts", "SOURCE-008 authorize() in lib/auth.ts"]


@pytest.mark.parametrize("word", ["true", "false"])
def test_a_setting_that_is_on_or_off_is_not_masked(word):
    from wapt.masking import redact

    assert redact(f"cors({{ credentials: {word} }})") == f"cors({{ credentials: {word} }})"
    assert redact("credentials: trueish-secret-value") == "credentials: ****"
