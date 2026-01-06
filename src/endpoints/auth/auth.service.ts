import {
  HttpException,
  HttpStatus,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import bcrypt from 'bcrypt';
import nodemailer from 'nodemailer';
import { Request } from 'express';
import { getIpFromRequest } from '@/utils/request';
import { prisma } from '../../../lib/prisma';
import SMTPTransport from 'nodemailer/lib/smtp-transport';
import { Inject } from '@nestjs/common';
import { RedisClientType } from 'redis';
import { REDIS_CLIENT } from '@/redis/redis.provider';

type TRequestWithCookies = Request & {
  cookies: {
    refresh_token?: string;
  };
};

const USER_COMMON_SELECT = {
  id: true,
  email: true,
  username: true,
  created_at: true,
  updated_at: true,
  role: true,
} as const;

const REDIS_TTL = 30 * 24 * 60 * 60 * 1000;

@Injectable()
export class AuthService {
  constructor(
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
    @Inject(REDIS_CLIENT)
    private readonly redis: RedisClientType,
  ) {}

  async getTokenData(token: string): Promise<{ userId: number } | null> {
    try {
      const decoded: { user_id: number } = await this.jwtService.verifyAsync(
        token,
        {
          secret: this.configService.get<string>('JWT_SECRET'),
        },
      );
      return { userId: decoded.user_id };
    } catch (_: any) {
      return null;
    }
  }

  async generateToken(userId: number, type: 'access' | 'refresh' = 'access') {
    const token = this.jwtService.sign(
      { user_id: userId },
      {
        secret: this.configService.get('JWT_SECRET'),
        expiresIn: type === 'access' ? '5m' : '30d',
      },
    );

    if (type === 'access') {
      return token;
    }

    const savedToken = await prisma.refreshToken.create({
      data: {
        token: token,
        /** 30 days */
        expires_at: new Date(Date.now() + REDIS_TTL),
        user: {
          connect: {
            id: userId,
          },
        },
      },
    });

    return savedToken.token;
  }

  async updateAccessToken(refreshToken: string) {
    const decoded: { user_id: number } = this.jwtService.verify(refreshToken);

    const savedToken = await prisma.refreshToken.findUnique({
      where: {
        token: refreshToken,
      },
    });

    const user = await prisma.user.findUnique({
      where: {
        id: decoded.user_id,
      },
    });

    if (!savedToken || !user || savedToken.user_id !== user.id) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    const accessToken = this.generateToken(user.id);

    return accessToken;
  }

  async registration(email: string, password: string, email_code: string) {
    const isCodeValid = await this.verifyCode(email, email_code);

    if (!isCodeValid) {
      throw new HttpException(
        {
          message: 'Введен некорректный код подтверждения',
          info: { type: 'code' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const userExist = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });

    const admins: string | undefined = this.configService.get('ADMINS');
    const adminsList = (admins || '').split(',');

    if (userExist) {
      throw new HttpException(
        {
          message: `Пользователь с email ${email} уже существует`,
          info: { type: 'email' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const createdUser = await prisma.user.create({
      data: {
        email: email,
        password: hashedPassword,
        role: adminsList.includes(email) ? 'god' : 'user',
      },
      select: USER_COMMON_SELECT,
    });

    const refreshToken = await this.generateToken(createdUser.id, 'refresh');
    const accessToken = this.generateToken(createdUser.id);

    return {
      user: createdUser,
      accessToken: accessToken,
      refreshToken: refreshToken,
    };
  }

  async login(email: string, password: string) {
    const user = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });

    if (!user) {
      throw new HttpException(
        {
          message: `Пользователь с email ${email} не найден!`,
          info: { type: 'email' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const passwordsMatch = await bcrypt.compare(password, user.password);

    if (!passwordsMatch) {
      throw new HttpException(
        { message: 'Неверный пароль', info: { type: 'password' } },
        HttpStatus.BAD_REQUEST,
      );
    }

    let refreshToken: string;

    const savedToken = await prisma.refreshToken.findUnique({
      where: {
        user_id: user.id,
      },
    });

    const accessToken = this.generateToken(user.id);
    const now = new Date();

    if (savedToken && savedToken.expires_at > now) {
      refreshToken = savedToken.token;
    } else {
      if (savedToken) {
        await prisma.refreshToken.delete({
          where: { user_id: user.id },
        });
      }
      refreshToken = await this.generateToken(user.id, 'refresh');
    }

    return {
      accessToken: accessToken,
      refreshToken: refreshToken,
    };
  }

  async checkUserPassword(email: string, password: string) {
    const user = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });

    if (!user) {
      throw new HttpException(
        {
          message: `Пользователь с email ${email} не найден!`,
          info: { type: 'email' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const passwordsMatch = await bcrypt.compare(password, user.password);

    if (!passwordsMatch) {
      throw new HttpException(
        { message: 'Неверный пароль', info: { type: 'password' } },
        HttpStatus.BAD_REQUEST,
      );
    }

    return {
      password: 'ok',
    };
  }

  async updateUserSystemData(userId: number, userIp?: string) {
    await prisma.user.update({
      where: { id: userId },
      data: {
        last_login: new Date(),
        last_ip: userIp || undefined,
      },
    });
  }

  async getUserFromTokens(request: Request): Promise<
    | {
        user?: {
          id: number;
          email: string;
          created_at: string | Date;
          updated_at: string | Date;
          role: 'god' | 'user';
        };
        accessToken?: string;
        refreshToken?: string;
        userIp?: string;
      }
    | undefined
  > {
    const accessToken = request.headers['authorization']?.split(' ')[1];
    const req = request as TRequestWithCookies;
    const refreshToken = req.cookies.refresh_token;
    const userIp = getIpFromRequest(request);

    if (!accessToken && !refreshToken) {
      return {
        userIp,
      };
    }

    let user: {
      id: number;
      email: string;
      username: string | null;
      created_at: string | Date;
      updated_at: string | Date;
      role: 'god' | 'user';
    } | null = null;

    if (accessToken) {
      const tokenData = await this.getTokenData(accessToken);

      user = tokenData
        ? await prisma.user.findUnique({
            where: {
              id: tokenData.userId,
            },
            select: USER_COMMON_SELECT,
          })
        : null;
    }

    if (user) {
      await this.updateUserSystemData(user.id, userIp);
      return {
        user: user,
        accessToken: accessToken,
        userIp,
      };
    }

    if (refreshToken) {
      const refreshData = await this.getTokenData(refreshToken);
      user = refreshData
        ? await prisma.user.findUnique({
            where: {
              id: refreshData.userId,
            },
            select: USER_COMMON_SELECT,
          })
        : null;

      if (!user) {
        return {
          userIp,
        };
      }

      const savedRefresh = await prisma.refreshToken.findUnique({
        where: {
          user_id: user.id,
        },
      });
      const now = new Date();

      if (!savedRefresh) {
        return {
          userIp,
        };
      }

      if (savedRefresh && savedRefresh.expires_at < now) {
        await prisma.refreshToken.delete({
          where: { user_id: user.id },
        });

        return {
          userIp,
        };
      }

      const accessToken = await this.generateToken(user.id);

      await this.updateUserSystemData(user.id, userIp);

      return {
        user: user,
        accessToken: accessToken,
        refreshToken: savedRefresh.token,
        userIp,
      };
    }
  }

  async logout(request: Request) {
    const user = await this.getUserFromTokens(request);
    if (user) {
      const tokenExists = await prisma.refreshToken.findUnique({
        where: { user_id: user.user?.id },
      });

      if (tokenExists) {
        await prisma.refreshToken.delete({
          where: {
            user_id: user.user?.id,
          },
        });
      }
    }
    return {
      message: 'Successfully logout',
    };
  }

  private generateEmailCode(): string {
    return Math.floor(1000 + Math.random() * 9000).toString();
  }

  async sendVerificationCode(
    email: string,
    userShouldExist?: boolean,
  ): Promise<void> {
    const userExist = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });

    if (userExist && !userShouldExist) {
      throw new HttpException(
        `Пользователь с email ${email} уже существует`,
        HttpStatus.BAD_REQUEST,
      );
    } else if (!userExist && userShouldExist) {
      throw new HttpException(
        {
          message: `Пользователь с email ${email} не найден`,
          info: { type: 'email' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const code = this.generateEmailCode();
    const key = `verification:${email}`;

    await this.redis.set(key, code, { EX: 300 });

    await this.sendEmail(email, code);
  }

  async verifyCode(email: string, code: string): Promise<boolean> {
    const key = `verification:${email}`;
    const storedCode = await this.redis.get(key);

    if (!storedCode || storedCode !== code) return false;

    await this.redis.del(key);

    return true;
  }

  async checkRestoreCode(email: string, code: string) {
    const userExist = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });

    if (!userExist) {
      throw new HttpException(
        {
          message: `Пользователь с email ${email} не найден`,
          info: { type: 'email' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const isCodeCorrect = await this.verifyCode(email, code);

    if (!isCodeCorrect) {
      throw new HttpException(
        {
          message: `Введен некорректный код подтверждения!`,
          info: { type: 'code' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    return true;
  }

  async restorePassword(email: string, password: string, email_code: string) {
    const isCodeValid = await this.verifyCode(email, email_code);

    if (!isCodeValid) {
      throw new HttpException(
        {
          message: 'Введен некорректный код подтверждения!',
          info: { type: 'code' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const userExist = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });

    if (!userExist) {
      throw new HttpException(
        {
          message: `Пользователь с email ${email} не найден`,
          info: { type: 'code' },
        },
        HttpStatus.BAD_REQUEST,
      );
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const updatedUser = await prisma.user.update({
      where: {
        email: email,
      },
      data: {
        password: hashedPassword,
      },
    });

    return {
      user_id: updatedUser.id,
      message: 'Пароль изменен',
    };
  }

  private async sendEmail(email: string, code: string): Promise<void> {
    const mailHost = this.configService.get<string>('MAIL_HOST');
    const mailPort = this.configService.get<string>('MAIL_PORT');
    const mailUser = this.configService.get<string>('MAIL_USER');
    const mailPass = this.configService.get<string>('MAIL_PASS');

    const transporter = nodemailer.createTransport<SMTPTransport.Options>({
      host: mailHost,
      port: Number(mailPort),
      secure: false,
      auth: {
        user: mailUser,
        pass: mailPass,
      },
      tls: {
        rejectUnauthorized: false,
      },
      logger: true,
      debug: true,
    } as SMTPTransport.Options);

    await transporter.sendMail({
      from: '"Gradior AI" <no-reply@interviewready.ru>',
      to: email,
      subject: 'Verification Code',
      text: `Your verification code is: ${code}`,
    });
  }
}
